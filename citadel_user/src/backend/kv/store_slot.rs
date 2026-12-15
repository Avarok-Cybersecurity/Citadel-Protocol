//! How an account's record store holds its slot files: their names, the store's compaction
//! policy, and its errors as the account backend reports them.

use super::sensitive::is_sensitive;
use super::slot::SlotFile;
use crate::misc::AccountError;
use citadel_kv::{BlockIo, CompactionPolicy, IoError, Purge};

/// The owner's thresholds (2026-12-14): no compaction while a store holds under 1 MiB, compaction
/// once half of it is dead records, and the compacted snapshot written in 256 KiB frames. A commit
/// that deletes or replaces a sensitive record (`sensitive`) compacts at once, whatever the size.
pub(crate) const ACCOUNT_STORE_POLICY: CompactionPolicy = CompactionPolicy {
    min_bytes: 1 << 20,
    waste_num: 1,
    waste_den: 2,
    snapshot_frame_bytes: 256 << 10,
    purge: Purge::Keys(is_sensitive),
};

/// The extensions of an account store's two slot files, beside where its whole-account file was.
pub(crate) const SLOT_EXTENSIONS: [&str; 2] = ["ckv0", "ckv1"];

/// A slot file as the store holds it.
pub(crate) struct Slot(pub(crate) Box<dyn SlotFile>);

impl BlockIo for Slot {
    fn len(&self) -> Result<u64, IoError> {
        self.0.len()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), IoError> {
        self.0.read_at(offset, buf)
    }
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), IoError> {
        self.0.write_at(offset, data)
    }
    fn set_len(&mut self, len: u64) -> Result<(), IoError> {
        self.0.set_len(len)
    }
    fn flush(&mut self) -> Result<(), IoError> {
        self.0.flush()
    }
}

/// A store error, as the account backend reports it.
pub(crate) fn kv_error(err: citadel_kv::Error) -> AccountError {
    AccountError::io(format!("account record store: {err}"))
}
