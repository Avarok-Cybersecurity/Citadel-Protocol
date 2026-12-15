//! File I/O Abstraction Layer
//!
//! Provides async file I/O traits that abstract over different storage backends
//! (standard filesystem via tokio::fs, or OPFS for WASM environments).

use crate::backend::kv::SlotFile;
use crate::misc::AccountError;
use async_trait::async_trait;

/// The extension of a file a write is still filling, before it is moved over its destination. A
/// write cut short leaves one behind; it is never the extension a loader filters on, so an
/// interrupted write is never read as a record.
pub const PARTIAL_WRITE_EXTENSION: &str = "cnactmp";

/// A directory entry returned by [`FileIO::read_dir`].
pub struct DirEntry {
    /// Full path string of the entry: the directory as it was asked for, joined to the entry's
    /// name with the store's own separator, so `\` on Windows. Read it as a path (its file name,
    /// its components), never by splitting on `/`.
    pub path: String,
    /// Whether this entry is a file (as opposed to a directory)
    pub is_file: bool,
    /// File extension, if any
    pub extension: Option<String>,
}

/// What a store says of a file without reading it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStat {
    /// The file's length in bytes.
    pub len: u64,
    /// When the file was last written, in milliseconds since the Unix epoch, where the store
    /// keeps that.
    pub modified_ms: Option<u64>,
}

/// Async trait for streaming writes to a file. The stores of this crate show nothing at the
/// file's path until `finish`, and the whole of it after: a stream dropped or cut short leaves at
/// most a file with [`PARTIAL_WRITE_EXTENSION`], which [`discard_interrupted_writes`] removes.
#[async_trait]
pub trait AsyncStreamWriter: Send + Sync {
    /// Write a chunk of data to the file.
    async fn write_chunk(&mut self, data: &[u8]) -> Result<(), AccountError>;
    /// Flush and finalize the file.
    async fn finish(self: Box<Self>) -> Result<(), AccountError>;
    /// Gives the write up, and removes what it has written. What the path held before stays.
    async fn abort(self: Box<Self>) -> Result<(), AccountError> {
        drop(self);
        Ok(())
    }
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
    /// The file at `path`, without its contents.
    async fn stat(&self, path: &str) -> Result<FileStat, AccountError> {
        Ok(FileStat {
            len: self.read_file(path).await?.len() as u64,
            modified_ms: None,
        })
    }
    /// Whether there is a file or a directory at `path`. Failing to find out is an error, so a
    /// store that cannot be read is never taken for one with room for a name.
    async fn exists(&self, path: &str) -> Result<bool, AccountError> {
        const SEPARATORS: [char; 2] = ['/', '\\'];
        let (parent, name) = path.rsplit_once(SEPARATORS).unwrap_or(("", path));
        let entries = self.read_dir(parent).await?;
        Ok(entries
            .iter()
            .any(|entry| entry.path.rsplit(SEPARATORS).next() == Some(name)))
    }
    /// The `len` bytes of the file at `path` that start at `offset`, or those there are before
    /// its end. The stores of this crate read no more of the file than that.
    async fn read_range(
        &self,
        path: &str,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, AccountError> {
        let file = self.read_file(path).await?;
        let start = usize::try_from(offset).map_or(file.len(), |offset| offset.min(file.len()));
        let end = start.saturating_add(len).min(file.len());
        Ok(file[start..end].to_vec())
    }
    /// How many bytes the store can still take, where it can say.
    async fn available_bytes(&self) -> Result<Option<u64>, AccountError> {
        Ok(None)
    }
    /// The slot file at `path` of an account's record store, created empty if absent, held open
    /// until dropped. A store that cannot hold one refuses: accounts cannot be stored in it.
    async fn open_slot(&self, path: &str) -> Result<Box<dyn SlotFile>, AccountError> {
        Err(AccountError::io(format!(
            "this file store cannot open the record store slot {path}"
        )))
    }
}

/// A name for a file a write is still filling. It is as long for any destination, so a
/// destination whose name is as long as names may be can still be written.
#[cfg(any(
    test,
    all(feature = "filesystem", not(target_family = "wasm")),
    all(feature = "browser-storage", target_family = "wasm")
))]
pub(crate) fn partial_write_name() -> String {
    format!(
        "{}.{PARTIAL_WRITE_EXTENSION}",
        uuid::Uuid::new_v4().simple()
    )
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

#[cfg(all(test, not(target_family = "wasm")))]
#[path = "file_io_tests.rs"]
mod tests;
