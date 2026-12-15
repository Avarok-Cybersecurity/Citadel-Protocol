//! One account's record store: the records of its fields and byte-map entries, the digest of
//! each as stored, and the batch that brings the store to a given set of records.

use super::keys::RecordKey;
use super::records_de::RecordSet;
use super::records_ser::Records;
use super::store_slot::{kv_error, Slot, ACCOUNT_STORE_POLICY};
use crate::backend::file_io::FileIO;
use crate::misc::AccountError;
use citadel_kv::codec::{digest, SUM_LEN};
use citadel_kv::{Batch, Op, Store};
use std::collections::HashMap;

pub(crate) struct AccountStore {
    store: Store<Slot>,
    /// Every account record stored, by key: the digest of its value.
    digests: HashMap<Vec<u8>, [u8; SUM_LEN]>,
}

impl AccountStore {
    /// Opens the store in `paths`, and gives what it holds.
    pub(crate) async fn open(
        io: &dyn FileIO,
        paths: &[String; 2],
    ) -> Result<(Self, RecordSet), AccountError> {
        let slots = [
            Slot(io.open_slot(&paths[0]).await?),
            Slot(io.open_slot(&paths[1]).await?),
        ];
        let (store, report) = Store::open(slots, ACCOUNT_STORE_POLICY).map_err(kv_error)?;
        let mut opened = Self {
            store,
            digests: HashMap::new(),
        };
        opened.settle(report.purged).await?;
        let records = opened.records()?;
        for (key, value) in records.iter() {
            let _ = opened.digests.insert(key.clone(), digest(value));
        }
        Ok((opened, records))
    }

    /// Every account record stored.
    pub(crate) fn records(&self) -> Result<RecordSet, AccountError> {
        let mut records = RecordSet::default();
        for key in self.store.keys_with_prefix(&[]).map_err(kv_error)? {
            if RecordKey::is_account(&key) {
                let value = self.store.get(&key).map_err(kv_error)?;
                records.insert(
                    key,
                    value.ok_or_else(|| AccountError::io("a listed record has no value"))?,
                );
            }
        }
        Ok(records)
    }

    /// The bookkeeping record `name`.
    pub(crate) fn meta(&self, name: &str) -> Result<Option<Vec<u8>>, AccountError> {
        self.store
            .get(RecordKey::meta(name).as_bytes())
            .map_err(kv_error)
    }

    /// The puts and deletes that make the stored records exactly `records`.
    pub(crate) fn diff(&self, records: &Records) -> Batch {
        let mut batch = Batch::new();
        let mut wanted = std::collections::HashSet::with_capacity(records.entries.len());
        for (key, value) in &records.entries {
            let _ = wanted.insert(key.as_bytes());
            if self.digests.get(key.as_bytes()) != Some(&digest(value)) {
                let _ = batch.put(key.as_bytes().to_vec(), value.clone());
            }
        }
        for key in self
            .digests
            .keys()
            .filter(|key| !wanted.contains(key.as_slice()))
        {
            let _ = batch.delete(key.clone());
        }
        batch
    }

    /// `batch` without the puts of values already stored and the deletes of keys not stored, so
    /// that storing what is there costs nothing. The digests say what is on disk, never only in
    /// memory, so a retry of a write that failed is never skipped. A batch that clears a prefix
    /// holding stored keys is kept whole: a put after the clear restores a key the digests show.
    pub(crate) fn prune(&self, batch: Batch) -> Batch {
        let clears = |prefix: &Vec<u8>| self.digests.keys().any(|key| key.starts_with(prefix));
        let clearing = batch
            .ops()
            .iter()
            .any(|op| matches!(op, Op::DeletePrefix { prefix } if clears(prefix)));
        if clearing {
            return batch;
        }
        let mut out = Batch::new();
        for op in batch.ops() {
            let needed = match op {
                Op::Put { key, value } => self.digests.get(key) != Some(&digest(value)),
                Op::Delete { key } => self.digests.contains_key(key),
                // Clears nothing stored (see above).
                Op::DeletePrefix { .. } => false,
            };
            if needed {
                let _ = out.push(op.clone());
            }
        }
        out
    }

    /// Applies `batch` as one frame and makes it durable. An error leaves the store unusable: the
    /// caller drops it and opens it again, which recovers what is on disk.
    pub(crate) async fn commit(&mut self, batch: &Batch) -> Result<(), AccountError> {
        if batch.is_empty() {
            return Ok(());
        }
        let generation = self.store.stats().generation;
        let committed = self.store.commit(batch);
        if matches!(
            committed,
            Ok(()) | Err(citadel_kv::Error::CommittedButCompactionFailed(_))
        ) {
            self.remember(batch);
        }
        committed.map_err(kv_error)?;
        let compacted = self.store.stats().generation != generation;
        self.settle(compacted).await
    }

    fn remember(&mut self, batch: &Batch) {
        for op in batch.ops() {
            match op {
                Op::Put { key, value } if RecordKey::is_account(key) => {
                    let _ = self.digests.insert(key.clone(), digest(value));
                }
                Op::Put { .. } => {}
                Op::Delete { key } => drop(self.digests.remove(key)),
                Op::DeletePrefix { prefix } => {
                    self.digests.retain(|key, _| !key.starts_with(prefix))
                }
            }
        }
    }

    /// Makes the last call durable. After a compaction (`compacted`), that includes the old
    /// slot's truncation, so that a power cut cannot bring back the bytes a purge removed.
    async fn settle(&mut self, compacted: bool) -> Result<(), AccountError> {
        let (slots, active) = self.store.slots_mut();
        // The slot in force first: after a compaction, the old one is only emptied.
        slots[active].0.settle().await?;
        let emptied = &mut slots[1 - active].0;
        emptied.settle().await?;
        if compacted {
            emptied.settle_truncation().await?;
        }
        Ok(())
    }
}
