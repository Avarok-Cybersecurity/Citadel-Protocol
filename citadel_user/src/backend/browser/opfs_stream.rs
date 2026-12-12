//! A streamed write to the Origin Private File System, open until it is finished or given up.

use super::commit::{self, Pending};
use super::js::{fail, local};
use super::opfs_dir::Dir;
use crate::backend::file_io::AsyncStreamWriter;
use crate::misc::AccountError;
use async_trait::async_trait;
use citadel_io::wasm::single_threaded::SingleThreaded;
use web_sys::FileSystemWritableFileStream;

pub(super) type OpenWrite = (Dir, Pending<FileSystemWritableFileStream>);

/// `None` once the write is finished or given up.
pub(super) struct OpfsStream {
    write: Option<SingleThreaded<OpenWrite>>,
    path: String,
}

impl OpfsStream {
    pub(super) fn new(write: OpenWrite, path: &str) -> Self {
        Self {
            write: Some(SingleThreaded::new(write)),
            path: path.to_string(),
        }
    }

    /// The open write, for its end.
    fn take(&mut self) -> Result<OpenWrite, AccountError> {
        let open = self.write.take().map(SingleThreaded::into_inner);
        open.ok_or_else(|| self.ended())
    }

    fn ended(&self) -> AccountError {
        AccountError::io(format!("browser store write {}: already ended", self.path))
    }
}

/// A browser keeps a file locked while a stream on it is open, and a stream nothing refers to
/// stays open until the worker's garbage is collected. The partial file itself stays, for the
/// sweep that opens the store next.
impl Drop for OpfsStream {
    fn drop(&mut self) {
        if let Some(write) = self.write.take() {
            write.into_inner().1.release();
        }
    }
}

#[async_trait]
impl AsyncStreamWriter for OpfsStream {
    async fn write_chunk(&mut self, data: &[u8]) -> Result<(), AccountError> {
        let (dir, pending) = self.write.as_ref().ok_or_else(|| self.ended())?.get();
        local(commit::put(dir, pending, data))
            .await
            .map_err(|e| fail("write", &self.path, e))
    }

    async fn finish(mut self: Box<Self>) -> Result<(), AccountError> {
        let (dir, pending) = self.take()?;
        local(async move { commit::commit(&dir, pending).await })
            .await
            .map_err(|e| fail("close", &self.path, e))
    }

    async fn abort(mut self: Box<Self>) -> Result<(), AccountError> {
        let (dir, pending) = self.take()?;
        local(async move { commit::abort(&dir, pending).await })
            .await
            .map_err(|e| fail("give up", &self.path, e))
    }
}
