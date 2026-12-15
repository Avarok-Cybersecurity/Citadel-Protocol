//! Loading the accounts at start, moving each whole-account file into a record store once.
//!
//! A migration writes the records, reopens the store, checks every record entry by entry and
//! rebuilds the account from them, and only then marks the store migrated. The whole-account
//! file stays until the next start that loads the store: that start removes it, then the mark.
//! A store found unmarked beside a whole-account file is a migration cut short, and is redone.
//! A migration that does not verify leaves the account on its file for this start, reported.

use super::account_store::AccountStore;
use super::accounts::{slot_paths, KvAccounts};
use super::keys::RecordKey;
use super::records_de::from_records;
use super::records_ser::to_records;
use super::store_slot::SLOT_EXTENSIONS;
use super::verify::{equivalent, stored_exactly};
use crate::client_account::ClientNetworkAccount;
use crate::hypernode_account::CNAC_SERIALIZED_EXTENSION;
use crate::misc::AccountError;
use crate::serialization::SyncIO;
use citadel_crypt::ratchets::Ratchet;
use citadel_kv::Batch;
use std::collections::{BTreeMap, HashMap};

/// The bookkeeping record of a store migrated from a whole-account file not yet removed.
pub(crate) const MIGRATED: &str = "migrated-from-whole-account-file";

type Account<R, Fcm> = ClientNetworkAccount<R, Fcm>;

#[derive(Default)]
struct Found {
    whole_file: bool,
    store: bool,
}

impl KvAccounts {
    /// Every account stored in `dirs`, migrated where it is still a whole-account file.
    pub(crate) async fn load<R: Ratchet, Fcm: Ratchet>(
        &self,
        dirs: &[&str],
    ) -> Result<HashMap<u64, Account<R, Fcm>>, AccountError> {
        let mut out = HashMap::new();
        for dir in dirs {
            let mut found: BTreeMap<u64, Found> = BTreeMap::new();
            for entry in self
                .io
                .read_dir(dir)
                .await?
                .into_iter()
                .filter(|entry| entry.is_file)
            {
                let path = std::path::Path::new(&entry.path);
                let cid = path
                    .file_stem()
                    .and_then(|stem| stem.to_str()?.parse::<u64>().ok());
                let (Some(cid), Some(ext)) = (cid, entry.extension.as_deref()) else {
                    continue;
                };
                let found = found.entry(cid).or_default();
                found.whole_file |= ext == CNAC_SERIALIZED_EXTENSION;
                found.store |= SLOT_EXTENSIONS.contains(&ext);
            }
            for (cid, found) in found {
                if let Some(account) = self.load_one(&format!("{dir}{cid}"), cid, found).await? {
                    let _ = out.insert(cid, account);
                }
            }
        }
        Ok(out)
    }

    async fn load_one<R: Ratchet, Fcm: Ratchet>(
        &self,
        stem: &str,
        cid: u64,
        found: Found,
    ) -> Result<Option<Account<R, Fcm>>, AccountError> {
        let whole_file = format!("{stem}.{CNAC_SERIALIZED_EXTENSION}");
        if found.store {
            match AccountStore::open(self.io.as_ref(), &slot_paths(stem)).await {
                Ok((mut store, records)) => {
                    let migrated = store.meta(MIGRATED)?.is_some();
                    if migrated || !found.whole_file {
                        let account: Account<R, Fcm> =
                            from_records(&records).map_err(AccountError::msg)?;
                        if migrated {
                            // The next good start: the old copy goes first, then the mark.
                            if found.whole_file {
                                self.io.remove_file(&whole_file).await?;
                            }
                            let mut done = Batch::new();
                            let _ = done.delete(RecordKey::meta(MIGRATED).into_bytes());
                            store.commit(&done).await?;
                        }
                        self.adopt(cid, store).await;
                        return Ok(Some(account));
                    }
                    drop(store);
                    self.discard(stem).await?;
                }
                Err(err) if found.whole_file => {
                    log::error!(target: "citadel", "Account {cid}'s record store does not open ({err}); running it on its whole-account file this start");
                    return self.on_whole_file(cid, &whole_file, err.to_string()).await;
                }
                Err(err) => {
                    log::error!(target: "citadel", "Account {cid}'s record store does not open, so the account is not loaded: {err}");
                    return Ok(None);
                }
            }
        }
        let bytes = self.io.read_file(&whole_file).await?;
        let Some(account) = decode::<R, Fcm>(cid, &whole_file, &bytes) else {
            return Ok(None);
        };
        match self.migrate(stem, &account, &bytes).await {
            Ok(store) => self.adopt(cid, store).await,
            Err(err) => {
                log::error!(target: "citadel", "Account {cid} did not migrate to a record store ({err}); it stays on its whole-account file this start");
                self.discard(stem).await?;
                self.keep_on_whole_file(cid, err.to_string());
            }
        }
        Ok(Some(account))
    }

    async fn on_whole_file<R: Ratchet, Fcm: Ratchet>(
        &self,
        cid: u64,
        path: &str,
        why: String,
    ) -> Result<Option<Account<R, Fcm>>, AccountError> {
        let account = decode(cid, path, &self.io.read_file(path).await?);
        if account.is_some() {
            self.keep_on_whole_file(cid, why);
        }
        Ok(account)
    }

    /// Writes `account`'s records into a fresh store and verifies them; marks it migrated.
    async fn migrate<R: Ratchet, Fcm: Ratchet>(
        &self,
        stem: &str,
        account: &Account<R, Fcm>,
        whole_file: &[u8],
    ) -> Result<AccountStore, AccountError> {
        let expected = to_records(account).map_err(AccountError::msg)?;
        self.learn(&expected)?;
        self.discard(stem).await?;
        let paths = slot_paths(stem);
        {
            let (mut store, _) = AccountStore::open(self.io.as_ref(), &paths).await?;
            store.commit(&store.diff(&expected)).await?;
        }
        let (mut store, stored) = AccountStore::open(self.io.as_ref(), &paths).await?;
        stored_exactly(&expected, &stored)?;
        let rebuilt: Account<R, Fcm> = from_records(&stored).map_err(AccountError::msg)?;
        let again = to_records(&rebuilt).map_err(AccountError::msg)?;
        let control = Account::<R, Fcm>::deserialize_from_vector(whole_file)?;
        equivalent(
            &expected,
            &again,
            &to_records(&control).map_err(AccountError::msg)?,
        )?;
        let mut mark = Batch::new();
        let _ = mark.put(RecordKey::meta(MIGRATED).into_bytes(), vec![1]);
        store.commit(&mark).await?;
        Ok(store)
    }

    /// Keeps `store`, just opened, as `cid`'s.
    pub(super) async fn adopt(&self, cid: u64, store: AccountStore) {
        *self.cell(cid).lock().await = Some(store);
        let _ = self.removed.lock().remove(&cid);
    }

    /// Runs `cid` on its whole-account file for this start, and records why.
    pub(super) fn keep_on_whole_file(&self, cid: u64, why: String) {
        let _ = self.legacy.write().insert(cid);
        self.kept.lock().push((cid, why));
    }

    /// The accounts this start runs on their whole-account files, and why.
    pub(crate) fn kept_on_whole_file(&self) -> Vec<(u64, String)> {
        self.kept.lock().clone()
    }

    /// Closes `stem`'s store and removes its slot files, if any.
    pub(super) async fn discard(&self, stem: &str) -> Result<(), AccountError> {
        for path in slot_paths(stem) {
            if self.io.exists(&path).await? {
                self.io.remove_file(&path).await?;
            }
        }
        Ok(())
    }
}

fn decode<R: Ratchet, Fcm: Ratchet>(cid: u64, path: &str, bytes: &[u8]) -> Option<Account<R, Fcm>> {
    match Account::<R, Fcm>::deserialize_from_vector(bytes) {
        Ok(account) => Some(account),
        Err(err) => {
            log::warn!(target: "citadel", "Account {cid}'s file {path} does not decode, so it is skipped: {err}");
            None
        }
    }
}
