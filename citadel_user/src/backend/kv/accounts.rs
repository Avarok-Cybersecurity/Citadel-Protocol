//! The record stores of every account a file backend holds, one store per account (the CID-0
//! account, which holds the node's shared values, included): opened on first use, kept open, and
//! dropped after a failed write so the next use recovers what is on disk. Removing one is in
//! `accounts_removal`.

use super::account_store::AccountStore;
use super::assemble::assemble;
use super::keys::RecordKey;
use super::records_ser::{leaf, segment, to_records, Records};
use super::store_slot::SLOT_EXTENSIONS;
use crate::backend::file_io::FileIO;
use crate::client_account::ClientNetworkAccount;
use crate::misc::AccountError;
use citadel_crypt::ratchets::Ratchet;
use citadel_io::tokio::sync::Mutex;
use citadel_kv::Batch;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

type Cell = Arc<Mutex<Option<AccountStore>>>;

pub(crate) struct KvAccounts {
    pub(super) io: Arc<dyn FileIO>,
    /// One cell per account, kept after the account is deleted: every write of a CID waits on the
    /// same lock, so none can open a second store over the same files.
    open: parking_lot::Mutex<HashMap<u64, Cell>>,
    /// Accounts whose store was removed: only a write of the whole account opens it again.
    pub(super) removed: parking_lot::Mutex<HashSet<u64>>,
    /// Accounts whose store may be behind memory: their next write is a whole-account diff.
    pub(super) stale: parking_lot::Mutex<HashSet<u64>>,
    /// Accounts this start runs on their whole-account file (a migration that did not verify).
    pub(super) legacy: parking_lot::RwLock<HashSet<u64>>,
    /// Where the byte map's records are, learnt from the serde names of the first account seen.
    byte_map: parking_lot::RwLock<Option<RecordKey>>,
    pub(super) kept: parking_lot::Mutex<Vec<(u64, String)>>,
}

/// The two slot files of the account whose files are named `stem` (`<dir><cid>`).
pub(crate) fn slot_paths(stem: &str) -> [String; 2] {
    SLOT_EXTENSIONS.map(|ext| format!("{stem}.{ext}"))
}

impl KvAccounts {
    pub(crate) fn new(io: Arc<dyn FileIO>) -> Self {
        Self {
            io,
            open: Default::default(),
            removed: Default::default(),
            stale: Default::default(),
            legacy: Default::default(),
            byte_map: Default::default(),
            kept: Default::default(),
        }
    }

    pub(crate) fn is_legacy(&self, cid: u64) -> bool {
        self.legacy.read().contains(&cid)
    }

    pub(crate) fn is_stale(&self, cid: u64) -> bool {
        self.stale.lock().contains(&cid)
    }

    /// Records whether `cid`'s stored copy is behind memory.
    pub(crate) fn set_stale(&self, cid: u64, stale: bool) {
        let mut set = self.stale.lock();
        let _changed = match stale {
            true => set.insert(cid),
            false => set.remove(&cid),
        };
    }

    /// Every CID with a cell.
    pub(super) fn open_cids(&self) -> Vec<u64> {
        self.open.lock().keys().copied().collect()
    }

    pub(super) fn cell(&self, cid: u64) -> Cell {
        self.open.lock().entry(cid).or_default().clone()
    }

    pub(super) fn learn(&self, records: &Records) -> Result<(), AccountError> {
        let Some(root) = records
            .keyed
            .iter()
            .min_by_key(|path| path.as_bytes().len())
        else {
            return Err(AccountError::msg("an account record has no keyed map"));
        };
        if records
            .keyed
            .iter()
            .any(|path| !path.as_bytes().starts_with(root.as_bytes()))
        {
            return Err(AccountError::msg(
                "an account record has more than one keyed map",
            ));
        }
        let mut known = self.byte_map.write();
        match known.as_ref() {
            Some(path) if path != root => Err(AccountError::msg(
                "accounts disagree on where their byte map is",
            )),
            _ => {
                *known = Some(root.clone());
                Ok(())
            }
        }
    }

    /// Opens `cid`'s store into `held` (its cell, locked) unless it is open. A removed store is
    /// opened again only to write the whole account (`recreate`), as registering one does:
    /// anything else that waited on it while it was removed, or comes after, finds it gone.
    async fn open_in(
        &self,
        held: &mut Option<AccountStore>,
        cid: u64,
        stem: &str,
        recreate: bool,
    ) -> Result<(), AccountError> {
        if held.is_some() {
            return Ok(());
        }
        if !recreate && self.removed.lock().contains(&cid) {
            return Err(AccountError::msg(format!("account {cid}'s store was deleted")));
        }
        *held = Some(AccountStore::open(self.io.as_ref(), &slot_paths(stem)).await?.0);
        let _ = self.removed.lock().remove(&cid);
        Ok(())
    }

    /// Runs `batch` (or, if `None`, the diff to `records`) on `cid`'s store, opening it if needed.
    async fn write(
        &self,
        cid: u64,
        stem: &str,
        records: Option<&Records>,
        batch: Option<Batch>,
    ) -> Result<(), AccountError> {
        let cell = self.cell(cid);
        let mut guard = cell.lock().await;
        self.open_in(&mut guard, cid, stem, records.is_some())
            .await?;
        let store = guard.as_mut().expect("opened above");
        let batch = match (records, batch) {
            (Some(records), None) => store.diff(records),
            (None, Some(batch)) => store.prune(batch),
            _ => return Err(AccountError::msg("a write is a diff or a batch, not both")),
        };
        match store.commit(&batch).await {
            Ok(()) => {
                let _ = self.stale.lock().remove(&cid);
                Ok(())
            }
            Err(err) => {
                *guard = None;
                let _ = self.stale.lock().insert(cid);
                Err(err)
            }
        }
    }

    /// Stores `cnac` as it is now: only the records that differ from those stored are written.
    pub(crate) async fn save<R: Ratchet, Fcm: Ratchet>(
        &self,
        stem: &str,
        cnac: &ClientNetworkAccount<R, Fcm>,
    ) -> Result<(), AccountError> {
        let records = to_records(cnac).map_err(AccountError::msg)?;
        self.learn(&records)?;
        self.write(cnac.get_cid(), stem, Some(&records), None).await
    }

    /// Stores the byte-map entries `sub_keys` of `(peer, key)` as memory holds them now, or every
    /// entry of `(peer, key)` for `None`: one frame, whatever their number.
    pub(crate) async fn save_entries<R: Ratchet, Fcm: Ratchet>(
        &self,
        stem: &str,
        cnac: &ClientNetworkAccount<R, Fcm>,
        (peer, key): (u64, &str),
        sub_keys: Option<&[String]>,
    ) -> Result<(), AccountError> {
        let cid = cnac.get_cid();
        let root = self.byte_map.read().clone();
        let Some(root) = root.filter(|_| !self.is_stale(cid)) else {
            return self.save(stem, cnac).await;
        };
        let under = root
            .child(&segment(&peer).map_err(AccountError::msg)?)
            .child(&segment(key).map_err(AccountError::msg)?);
        let mut batch = Batch::new();
        {
            let state = cnac.read();
            let values = state.byte_map.get(&peer).and_then(|keys| keys.get(key));
            let named: Vec<&String> = match sub_keys {
                Some(sub_keys) => sub_keys.iter().collect(),
                None => {
                    let _ = batch.delete_prefix(under.as_bytes().to_vec());
                    values
                        .map(|values| values.keys().collect())
                        .unwrap_or_default()
                }
            };
            for sub_key in named {
                let path = under.child(&segment(sub_key.as_str()).map_err(AccountError::msg)?);
                match values.and_then(|values| values.get(sub_key)) {
                    Some(value) => {
                        let _ = batch.put(
                            path.into_bytes(),
                            leaf(value).map_err(|e| AccountError::msg(e.to_string()))?,
                        );
                    }
                    None => drop(batch.delete(path.into_bytes())),
                }
            }
        }
        self.write(cid, stem, None, Some(batch)).await
    }

    /// `cnac`'s whole-account bincode as its store holds it (see `assemble`).
    pub(crate) async fn stored_bytes<R: Ratchet, Fcm: Ratchet>(
        &self,
        stem: &str,
        cnac: &ClientNetworkAccount<R, Fcm>,
    ) -> Result<Vec<u8>, AccountError> {
        let layout = to_records(cnac).map_err(AccountError::msg)?.layout;
        let cell = self.cell(cnac.get_cid());
        let mut guard = cell.lock().await;
        self.open_in(&mut guard, cnac.get_cid(), stem, false).await?;
        let stored = guard.as_ref().expect("opened above").records()?;
        assemble(&layout, &stored).map_err(AccountError::msg)
    }
}

#[cfg(all(test, feature = "filesystem", not(target_family = "wasm")))]
#[path = "accounts_removal_tests.rs"]
mod removal_tests;
