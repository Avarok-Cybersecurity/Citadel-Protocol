//! [`FileIO`] over IndexedDB, for a browser without a writable Origin Private File System.
//!
//! How files lie in the database is `idb_db`. Directories are implicit, as in an object store: a
//! directory exists while a file under it does. Every write is one transaction, and a call
//! returns only once it has committed, so a page killed mid-write leaves the previous file.

use super::idb_db as db;
use super::idb_manifest::{Manifest, Stored, CHUNK};
use super::js::{self, fail, local};
use super::paths;
use crate::backend::file_io::{partial_write_name, AsyncStreamWriter, DirEntry, FileIO, FileStat};
#[cfg(feature = "idb-chunks")]
use crate::backend::kv::SlotFile;
use crate::misc::AccountError;
use async_trait::async_trait;
use wasm_bindgen::JsValue;

/// The IndexedDB database `name`, holding the files of one store.
pub struct IdbFileIO {
    name: String,
}

impl IdbFileIO {
    pub fn new(name: impl Into<String>) -> Self {
        Self { name: name.into() }
    }
}

async fn read(name: &str, key: String) -> Result<Option<Vec<u8>>, JsValue> {
    match db::get(name, &key).await? {
        None => Ok(None),
        Some(Stored::Whole(bytes)) => Ok(Some(bytes.to_vec())),
        Some(Stored::Chunked(manifest)) => {
            let len = usize::try_from(manifest.len)
                .map_err(|_| JsValue::from_str("the file is too large to read whole"))?;
            db::read_chunks(name, &manifest, 0, len).await.map(Some)
        }
    }
}

async fn read_range(
    name: &str,
    key: String,
    offset: u64,
    len: usize,
) -> Result<Option<Vec<u8>>, JsValue> {
    match db::get(name, &key).await? {
        None => Ok(None),
        Some(Stored::Whole(bytes)) => {
            let from = u32::try_from(offset).unwrap_or(u32::MAX);
            let to = offset.saturating_add(len as u64);
            let to = u32::try_from(to).unwrap_or(u32::MAX);
            Ok(Some(bytes.subarray(from, to).to_vec()))
        }
        Some(Stored::Chunked(manifest)) => db::read_chunks(name, &manifest, offset, len)
            .await
            .map(Some),
    }
}

async fn stat(name: &str, key: String) -> Result<Option<FileStat>, JsValue> {
    Ok(db::get(name, &key).await?.map(|stored| match stored {
        Stored::Whole(bytes) => FileStat {
            len: u64::from(bytes.length()),
            modified_ms: None,
        },
        Stored::Chunked(manifest) => FileStat {
            len: manifest.len,
            modified_ms: Some(manifest.modified_ms),
        },
    }))
}

fn not_found(path: &str) -> AccountError {
    AccountError::io(format!("browser store read {path}: no such file"))
}

#[async_trait]
impl FileIO for IdbFileIO {
    /// Directories are implicit; the path is only checked.
    async fn create_dir_all(&self, path: &str) -> Result<(), AccountError> {
        paths::dir_prefix(path).map(|_| ())
    }

    async fn write_file(&self, path: &str, data: &[u8]) -> Result<(), AccountError> {
        let key = paths::key(path)?;
        local(db::put_whole(&self.name, key, data))
            .await
            .map_err(|e| fail("write", path, e))
    }

    async fn read_file(&self, path: &str) -> Result<Vec<u8>, AccountError> {
        let key = paths::key(path)?;
        local(read(&self.name, key))
            .await
            .map_err(|e| fail("read", path, e))?
            .ok_or_else(|| not_found(path))
    }

    async fn remove_file(&self, path: &str) -> Result<(), AccountError> {
        let key = paths::key(path)?;
        local(db::delete(&self.name, key, None))
            .await
            .map_err(|e| fail("remove", path, e))
    }

    async fn remove_dir_all(&self, path: &str) -> Result<(), AccountError> {
        let (key, prefix) = (paths::key(path)?, paths::dir_prefix(path)?);
        local(db::delete(&self.name, key, Some(prefix)))
            .await
            .map_err(|e| fail("remove dir", path, e))
    }

    async fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>, AccountError> {
        let prefix = paths::dir_prefix(path)?;
        let keys = local(db::keys(&self.name, &prefix))
            .await
            .map_err(|e| fail("list", path, e))?;
        paths::children(path, keys.iter().map(String::as_str))
    }

    async fn create_streaming_writer(
        &self,
        path: &str,
    ) -> Result<Box<dyn AsyncStreamWriter>, AccountError> {
        let key = paths::key(path)?;
        let partial = match key.rsplit_once('/') {
            Some((dir, _name)) => format!("{dir}/{}", partial_write_name()),
            None => partial_write_name(),
        };
        let manifest = Manifest::begin(CHUNK);
        // First, so the chunks of a write cut short are found by the name of its partial file.
        local(db::put_manifest(&self.name, &partial, None, &manifest))
            .await
            .map_err(|e| fail("open for writing", path, e))?;
        Ok(Box::new(IdbStream {
            name: self.name.clone(),
            path: path.to_string(),
            key,
            partial,
            manifest,
            unwritten: Vec::new(),
        }))
    }

    async fn stat(&self, path: &str) -> Result<FileStat, AccountError> {
        let key = paths::key(path)?;
        local(stat(&self.name, key))
            .await
            .map_err(|e| fail("stat", path, e))?
            .ok_or_else(|| not_found(path))
    }

    async fn exists(&self, path: &str) -> Result<bool, AccountError> {
        let file = local(stat(&self.name, paths::key(path)?)).await;
        let is_file = file.map_err(|e| fail("look for", path, e))?.is_some();
        // A directory is the files under it.
        Ok(is_file || !self.read_dir(path).await?.is_empty())
    }

    async fn read_range(
        &self,
        path: &str,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, AccountError> {
        let key = paths::key(path)?;
        local(read_range(&self.name, key, offset, len))
            .await
            .map_err(|e| fail("read", path, e))?
            .ok_or_else(|| not_found(path))
    }

    #[cfg(feature = "idb-chunks")]
    async fn open_slot(&self, path: &str) -> Result<Box<dyn SlotFile>, AccountError> {
        super::idb_slot::open(&self.name, path).await
    }

    async fn available_bytes(&self) -> Result<Option<u64>, AccountError> {
        local(js::available_bytes())
            .await
            .map_err(|e| fail("estimate", "", e))
    }
}

/// A file being written: its chunks are stored as they fill, under a manifest at `partial`.
struct IdbStream {
    name: String,
    path: String,
    key: String,
    partial: String,
    /// `len` counts the bytes stored, which are whole chunks until `finish`.
    manifest: Manifest,
    unwritten: Vec<u8>,
}

impl IdbStream {
    /// Stores the first `len` unwritten bytes.
    async fn store(&mut self, len: usize) -> Result<(), AccountError> {
        if len == 0 {
            return Ok(());
        }
        let first = self.manifest.len / CHUNK as u64;
        local(db::put_chunks(
            &self.name,
            &self.manifest,
            first,
            &self.unwritten[..len],
        ))
        .await
        .map_err(|e| fail("write", &self.path, e))?;
        let _stored = self.unwritten.drain(..len);
        self.manifest.len += len as u64;
        Ok(())
    }
}

#[async_trait]
impl AsyncStreamWriter for IdbStream {
    async fn write_chunk(&mut self, data: &[u8]) -> Result<(), AccountError> {
        self.unwritten.extend_from_slice(data);
        self.store(self.unwritten.len() / CHUNK * CHUNK).await
    }

    async fn finish(mut self: Box<Self>) -> Result<(), AccountError> {
        self.store(self.unwritten.len()).await?;
        local(db::put_manifest(
            &self.name,
            &self.key,
            Some(&self.partial),
            &self.manifest,
        ))
        .await
        .map_err(|e| fail("close", &self.path, e))
    }

    async fn abort(self: Box<Self>) -> Result<(), AccountError> {
        let IdbStream {
            name,
            path,
            partial,
            ..
        } = *self;
        local(db::delete(&name, partial, None))
            .await
            .map_err(|e| fail("give up", &path, e))
    }
}
