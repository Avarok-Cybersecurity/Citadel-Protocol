//! File I/O Abstraction Layer
//!
//! Provides async file I/O traits that abstract over different storage backends
//! (standard filesystem via tokio::fs, or OPFS for WASM environments).

use crate::misc::AccountError;
use async_trait::async_trait;

/// The extension of a file a write is still filling, before it is moved over its destination. A
/// write cut short leaves one behind; it is never the extension a loader filters on, so an
/// interrupted write is never read as a record.
pub const PARTIAL_WRITE_EXTENSION: &str = "cnactmp";

/// A directory entry returned by [`FileIO::read_dir`].
pub struct DirEntry {
    /// Full path string of the entry
    pub path: String,
    /// Whether this entry is a file (as opposed to a directory)
    pub is_file: bool,
    /// File extension, if any
    pub extension: Option<String>,
}

/// Async trait for streaming writes to a file.
#[async_trait]
pub trait AsyncStreamWriter: Send + Sync {
    /// Write a chunk of data to the file.
    async fn write_chunk(&mut self, data: &[u8]) -> Result<(), AccountError>;
    /// Flush and finalize the file.
    async fn finish(self: Box<Self>) -> Result<(), AccountError>;
}

/// Async file I/O abstraction. Implementations provide either standard filesystem
/// or OPFS-based storage.
#[async_trait]
pub trait FileIO: Send + Sync + 'static {
    /// Recursively create all directories in the given path.
    async fn create_dir_all(&self, path: &str) -> Result<(), AccountError>;
    /// Write `data` to the file at `path`, creating or overwriting it.
    async fn write_file(&self, path: &str, data: &[u8]) -> Result<(), AccountError>;
    /// Read the entire contents of the file at `path`.
    async fn read_file(&self, path: &str) -> Result<Vec<u8>, AccountError>;
    /// Remove the file at `path`.
    async fn remove_file(&self, path: &str) -> Result<(), AccountError>;
    /// Recursively remove the directory at `path` and all its contents.
    async fn remove_dir_all(&self, path: &str) -> Result<(), AccountError>;
    /// List entries in the directory at `path` (non-recursive).
    async fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>, AccountError>;
    /// Create a streaming writer for the file at `path`.
    async fn create_streaming_writer(
        &self,
        path: &str,
    ) -> Result<Box<dyn AsyncStreamWriter>, AccountError>;
}

/// Remove, anywhere under the directory `path`, what writes cut short by a crash or a reload left
/// behind: files with [`PARTIAL_WRITE_EXTENSION`], and nothing else. For when a store is opened. A
/// writer still running may rename its partial file, or remove a directory, while the sweep walks:
/// an entry gone by the time the sweep acts on it is what the sweep wants, not a failure.
pub async fn discard_interrupted_writes(
    file_io: &dyn FileIO,
    path: &str,
) -> Result<(), AccountError> {
    let mut dirs = vec![(path.to_string(), None::<String>)];
    while let Some((dir, parent)) = dirs.pop() {
        let entries = match file_io.read_dir(&dir).await {
            Ok(entries) => entries,
            Err(err) => match parent {
                Some(parent) if gone(file_io, &parent, &dir).await? => continue,
                _ => return Err(err),
            },
        };
        for entry in entries {
            match (entry.is_file, entry.extension.as_deref()) {
                (false, _) => dirs.push((entry.path, Some(dir.clone()))),
                (true, Some(PARTIAL_WRITE_EXTENSION)) => {
                    log::warn!(target: "citadel", "Discarding an interrupted write: {}", entry.path);
                    if let Err(err) = file_io.remove_file(&entry.path).await {
                        if !gone(file_io, &dir, &entry.path).await? {
                            return Err(err);
                        }
                    }
                }
                (true, _) => {}
            }
        }
    }
    Ok(())
}

/// Whether `path` is no longer listed in its directory `parent`.
async fn gone(file_io: &dyn FileIO, parent: &str, path: &str) -> Result<bool, AccountError> {
    let entries = file_io.read_dir(parent).await?;
    Ok(!entries.iter().any(|entry| entry.path == path))
}
