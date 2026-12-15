//! A slot file of an account's record store, as a file store opens it.

use crate::misc::AccountError;
use async_trait::async_trait;
use citadel_kv::BlockIo;

/// One of the two files of an account's record store. Reads and writes are synchronous (a std
/// file, an OPFS sync access handle, an in-memory IndexedDB image); `settle` makes durable what
/// the last calls flushed where a flush alone cannot (IndexedDB commits its image there).
#[async_trait]
pub trait SlotFile: BlockIo + Send {
    /// Makes everything flushed so far durable.
    async fn settle(&mut self) -> Result<(), AccountError>;
    /// Makes durable the truncation a compaction left in this slot, which the store does without
    /// a barrier of its own. The caller awaits it; where the platform has a blocking pool, the
    /// barrier runs there, never on the caller's thread.
    async fn settle_truncation(&mut self) -> Result<(), AccountError>;
}

/// The slot file at `path` on the local disk (`StdFileIO::open_slot`).
#[cfg(all(feature = "filesystem", any(unix, windows)))]
pub(crate) fn open_file(path: &str) -> Result<Box<dyn SlotFile>, AccountError> {
    citadel_kv::FileSlot::open(path)
        .map(|slot| Box::new(slot) as Box<dyn SlotFile>)
        .map_err(|err| {
            citadel_io::error!(
                citadel_io::ErrorCode::Io,
                format!("open slot {path:?}: {err}")
            )
        })
}

#[cfg(all(feature = "filesystem", any(unix, windows)))]
#[async_trait]
impl SlotFile for citadel_kv::FileSlot {
    /// `flush` is `sync_data`: there is nothing left to settle.
    async fn settle(&mut self) -> Result<(), AccountError> {
        Ok(())
    }

    /// `sync_data` on another handle to the file, on the blocking pool.
    async fn settle_truncation(&mut self) -> Result<(), AccountError> {
        let mut handle = self
            .try_clone()
            .map_err(|err| AccountError::io(format!("clone a slot handle: {err}")))?;
        citadel_io::spawn_blocking(move || handle.flush())
            .await
            .map_err(|err| AccountError::io(format!("slot barrier task: {err}")))?
            .map_err(|err| AccountError::io(err.message))
    }
}
