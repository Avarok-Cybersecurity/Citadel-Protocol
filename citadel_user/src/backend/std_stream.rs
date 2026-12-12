//! A file written a chunk at a time, and read a range at a time, on the standard filesystem.

use super::rename_replacing;
use crate::backend::file_io::{partial_write_name, AsyncStreamWriter};
use crate::misc::AccountError;
use async_trait::async_trait;
use citadel_io::tokio;
use std::path::Path;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

/// `op` on `path` failed with `err`: for want of space, or otherwise.
fn failed(op: &str, path: &str, err: std::io::Error) -> AccountError {
    match err.kind() {
        std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded => {
            citadel_io::error!(citadel_io::ErrorCode::BackendStorageFull, path.to_string())
        }
        _ => citadel_io::error!(citadel_io::ErrorCode::Io, format!("{op} {path:?}: {err}")),
    }
}

/// Fills a partial file beside `path`, and moves it there on `finish`, so `path` holds what it
/// held before until it holds all of the new file.
pub(super) struct StdStreamWriter {
    path: String,
    partial: String,
    writer: tokio::io::BufWriter<tokio::fs::File>,
}

impl StdStreamWriter {
    pub(super) async fn begin(path: &str) -> Result<Self, AccountError> {
        let partial = Path::new(path).with_file_name(partial_write_name());
        let partial = partial.to_string_lossy().to_string();
        let file = tokio::fs::File::create(&partial)
            .await
            .map_err(|err| failed("create", path, err))?;
        Ok(Self {
            path: path.to_string(),
            partial,
            writer: tokio::io::BufWriter::new(file),
        })
    }
}

#[async_trait]
impl AsyncStreamWriter for StdStreamWriter {
    async fn write_chunk(&mut self, data: &[u8]) -> Result<(), AccountError> {
        self.writer
            .write_all(data)
            .await
            .map_err(|err| failed("write_chunk", &self.path, err))
    }

    async fn finish(mut self: Box<Self>) -> Result<(), AccountError> {
        self.writer
            .flush()
            .await
            .map_err(|err| failed("flush", &self.path, err))?;
        // Closed before the move: Windows does not rename a file that is open.
        let file = self.writer.into_inner();
        file.sync_all()
            .await
            .map_err(|err| failed("sync_all", &self.path, err))?;
        drop(file.into_std().await);
        rename_replacing(&self.partial, &self.path)
            .await
            .map_err(|err| failed("rename", &self.path, err))
    }

    async fn abort(self: Box<Self>) -> Result<(), AccountError> {
        let StdStreamWriter {
            path,
            partial,
            writer,
        } = *self;
        drop(writer.into_inner().into_std().await);
        tokio::fs::remove_file(&partial)
            .await
            .map_err(|err| failed("abort", &path, err))
    }
}

pub(super) async fn read_range(path: &str, offset: u64, len: usize) -> std::io::Result<Vec<u8>> {
    let mut file = tokio::fs::File::open(path).await?;
    let _at = file.seek(std::io::SeekFrom::Start(offset)).await?;
    let mut out = Vec::new();
    let _read = file.take(len as u64).read_to_end(&mut out).await?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::failed;
    use citadel_io::ErrorCode;
    use std::io::{Error, ErrorKind};

    #[test]
    fn a_full_disk_is_told_from_any_other_failure() {
        let code = |kind| failed("write_chunk", "/a", Error::from(kind)).code();
        assert_eq!(code(ErrorKind::StorageFull), ErrorCode::BackendStorageFull);
        assert_eq!(code(ErrorKind::PermissionDenied), ErrorCode::Io);
    }
}
