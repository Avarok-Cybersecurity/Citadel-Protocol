//! A file in a store, sent without holding it in memory.

use crate::backend::file_io::FileIO;
use crate::misc::AccountError;
use async_trait::async_trait;
use citadel_crypt::misc::CryptError;
use citadel_crypt::scramble::async_source::AsyncObjectStream;
use citadel_crypt::scramble::streaming_crypt_scrambler::{FixedSizedSource, ObjectSource};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The file at a path of a store, read from the store a group at a time.
pub struct StoredObject {
    store: Arc<dyn FileIO>,
    path: String,
    len: u64,
}

impl StoredObject {
    /// The file at `path` of `store`, which must be there.
    pub async fn open(store: Arc<dyn FileIO>, path: String) -> Result<Self, AccountError> {
        let len = store.stat(&path).await?.len;
        Ok(Self { store, path, len })
    }
}

impl ObjectSource for StoredObject {
    fn try_get_stream(&mut self) -> Result<Box<dyn FixedSizedSource>, CryptError> {
        Err(CryptError::encrypt(format!(
            "{} is in a store that is read asynchronously",
            self.path
        )))
    }

    fn try_get_async_stream(&mut self) -> Option<Result<Box<dyn AsyncObjectStream>, CryptError>> {
        Some(Ok(Box::new(Reader {
            store: self.store.clone(),
            path: self.path.clone(),
            len: self.len,
            offset: 0,
        })))
    }

    fn get_source_name(&self) -> Result<String, CryptError> {
        Path::new(&self.path)
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .ok_or_else(|| CryptError::encrypt(format!("{} names no file", self.path)))
    }

    /// Not a path this process can open: the store reads it.
    fn path(&self) -> Option<PathBuf> {
        None
    }
}

struct Reader {
    store: Arc<dyn FileIO>,
    path: String,
    len: u64,
    offset: u64,
}

#[async_trait]
impl AsyncObjectStream for Reader {
    fn length(&self) -> u64 {
        self.len
    }

    async fn next_exact(&mut self, len: usize) -> std::io::Result<Vec<u8>> {
        let bytes = self
            .store
            .read_range(&self.path, self.offset, len)
            .await
            .map_err(|err| std::io::Error::other(err.to_string()))?;
        // The file is not what it was when the transfer began.
        if bytes.len() != len {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!("{} became shorter while it was sent", self.path),
            ));
        }
        self.offset += len as u64;
        Ok(bytes)
    }
}
