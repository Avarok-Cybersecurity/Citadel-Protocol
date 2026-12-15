//! Slot files of account record stores, on the real disk, with a test's hooks on the two points
//! where a store's write can fail or be slow: writing bytes, and making them durable.

use async_trait::async_trait;
use citadel_io::tokio;
use citadel_kv::{BlockIo, FileSlot, IoError};
use citadel_user::backend::kv::SlotFile;
use citadel_user::misc::AccountError;
use std::sync::Arc;
use std::time::Duration;

/// What a test does at a slot's writes and settles.
pub trait SlotHooks: Send + Sync {
    /// Before each write of `len` bytes: an error refuses it; `true` writes them with a bit
    /// flipped, as a disk that corrupts silently would.
    fn on_write(&self, len: usize) -> Result<bool, IoError>;
    /// Before each settle: how long to hold it.
    fn settle_delay(&self) -> Option<Duration>;
    /// Before each truncation, flush and settle: an error refuses it.
    fn on_barrier(&self) -> Result<(), IoError>;
}

pub struct HookedSlot {
    inner: FileSlot,
    hooks: Arc<dyn SlotHooks>,
}

/// The slot at `path`, with `hooks`.
pub fn hooked_slot(
    path: &str,
    hooks: Arc<dyn SlotHooks>,
) -> Result<Box<dyn SlotFile>, AccountError> {
    let inner = FileSlot::open(path).map_err(|err| AccountError::msg(err.to_string()))?;
    Ok(Box::new(HookedSlot { inner, hooks }))
}

impl BlockIo for HookedSlot {
    fn len(&self) -> Result<u64, IoError> {
        self.inner.len()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), IoError> {
        self.inner.read_at(offset, buf)
    }
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), IoError> {
        if !self.hooks.on_write(data.len())? {
            return self.inner.write_at(offset, data);
        }
        let mut flipped = data.to_vec();
        if let Some(last) = flipped.last_mut() {
            *last ^= 1;
        }
        self.inner.write_at(offset, &flipped)
    }
    fn set_len(&mut self, len: u64) -> Result<(), IoError> {
        self.hooks.on_barrier()?;
        self.inner.set_len(len)
    }
    fn flush(&mut self) -> Result<(), IoError> {
        self.hooks.on_barrier()?;
        self.inner.flush()
    }
}

#[async_trait]
impl SlotFile for HookedSlot {
    async fn settle(&mut self) -> Result<(), AccountError> {
        if let Some(delay) = self.hooks.settle_delay() {
            tokio::time::sleep(delay).await;
        }
        self.hooks
            .on_barrier()
            .map_err(|err| AccountError::msg(err.message))?;
        self.inner.settle().await
    }
    async fn settle_truncation(&mut self) -> Result<(), AccountError> {
        self.hooks
            .on_barrier()
            .map_err(|err| AccountError::msg(err.message))?;
        self.inner.settle_truncation().await
    }
}
