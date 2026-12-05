//! [`FileIO`] over IndexedDB, for a browser without a writable Origin Private File System.
//!
//! One object store holds every file: the key is the file's path (`paths::key`), the value its
//! bytes. Directories are implicit, as in an object store: a directory exists while a file under
//! it does. Every write is one transaction, and a call returns only once it has committed, so a
//! page killed mid-write leaves the previous value.

use super::js::{self, fail, local};
use super::paths;
use crate::backend::file_io::{AsyncStreamWriter, DirEntry, FileIO};
use crate::misc::AccountError;
use async_trait::async_trait;
use wasm_bindgen::{JsCast, JsValue};
use web_sys::{IdbDatabase, IdbKeyRange, IdbObjectStore, IdbTransactionMode};

const STORE: &str = "files";
const VERSION: u32 = 1;
/// Above every character a path segment holds, so `[prefix, prefix + HIGH)` spans a directory.
const HIGH: char = '\u{10FFFF}';

/// The IndexedDB database `name`, holding the files of one store.
pub struct IdbFileIO {
    name: String,
}

impl IdbFileIO {
    pub fn new(name: impl Into<String>) -> Self {
        Self { name: name.into() }
    }
}

async fn open(name: &str) -> Result<IdbDatabase, JsValue> {
    let request = js::idb_factory()?.open_with_u32(name, VERSION)?;
    let upgrading = request.clone();
    let on_upgrade = wasm_bindgen::closure::Closure::once_into_js(move |_: web_sys::Event| {
        if let Ok(db) = upgrading
            .result()
            .and_then(|db| db.dyn_into::<IdbDatabase>())
        {
            if !db.object_store_names().contains(STORE) {
                let _ = db.create_object_store(STORE);
            }
        }
    });
    request.set_onupgradeneeded(Some(on_upgrade.unchecked_ref()));
    js::request(&request).await?.dyn_into()
}

fn store(
    db: &IdbDatabase,
    mode: IdbTransactionMode,
) -> Result<(web_sys::IdbTransaction, IdbObjectStore), JsValue> {
    let tx = db.transaction_with_str_and_mode(STORE, mode)?;
    let store = tx.object_store(STORE)?;
    Ok((tx, store))
}

/// The keys of every file under the directory `prefix` (all files for the root).
fn under(prefix: &str) -> Result<Option<IdbKeyRange>, JsValue> {
    match prefix.is_empty() {
        true => Ok(None),
        false => IdbKeyRange::bound(
            &JsValue::from_str(prefix),
            &JsValue::from_str(&format!("{prefix}{HIGH}")),
        )
        .map(Some),
    }
}

async fn put(name: &str, key: String, data: &[u8]) -> Result<(), JsValue> {
    let db = open(name).await?;
    let (tx, store) = store(&db, IdbTransactionMode::Readwrite)?;
    let value = js_sys::Uint8Array::from(data);
    let _put = store.put_with_key(&value, &JsValue::from_str(&key))?;
    let done = js::committed(&tx).await;
    db.close();
    done
}

async fn get(name: &str, key: String) -> Result<Option<Vec<u8>>, JsValue> {
    let db = open(name).await?;
    let (_tx, store) = store(&db, IdbTransactionMode::Readonly)?;
    let value = js::request(&store.get(&JsValue::from_str(&key))?).await;
    db.close();
    let value = value?;
    match value.is_undefined() {
        true => Ok(None),
        false => Ok(Some(js_sys::Uint8Array::new(&value).to_vec())),
    }
}

/// Deletes `key` itself, and everything under it when `prefix` is given.
async fn delete(name: &str, key: String, prefix: Option<String>) -> Result<(), JsValue> {
    let db = open(name).await?;
    let (tx, store) = store(&db, IdbTransactionMode::Readwrite)?;
    let _file = store.delete(&JsValue::from_str(&key))?;
    if let Some(range) = prefix.as_deref().map(under).transpose()?.flatten() {
        let _under = store.delete(&range)?;
    }
    let done = js::committed(&tx).await;
    db.close();
    done
}

async fn keys(name: &str, prefix: &str) -> Result<Vec<String>, JsValue> {
    let db = open(name).await?;
    let (_tx, store) = store(&db, IdbTransactionMode::Readonly)?;
    let request = match under(prefix)? {
        Some(range) => store.get_all_keys_with_key(&range)?,
        None => store.get_all_keys()?,
    };
    let found = js::request(&request).await;
    db.close();
    let found: js_sys::Array = found?.dyn_into()?;
    Ok(found.iter().filter_map(|key| key.as_string()).collect())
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
        local(put(&self.name, key, data))
            .await
            .map_err(|e| fail("write", path, e))
    }

    async fn read_file(&self, path: &str) -> Result<Vec<u8>, AccountError> {
        let key = paths::key(path)?;
        local(get(&self.name, key))
            .await
            .map_err(|e| fail("read", path, e))?
            .ok_or_else(|| not_found(path))
    }

    async fn remove_file(&self, path: &str) -> Result<(), AccountError> {
        let key = paths::key(path)?;
        local(delete(&self.name, key, None))
            .await
            .map_err(|e| fail("remove", path, e))
    }

    async fn remove_dir_all(&self, path: &str) -> Result<(), AccountError> {
        let (key, prefix) = (paths::key(path)?, paths::dir_prefix(path)?);
        local(delete(&self.name, key, Some(prefix)))
            .await
            .map_err(|e| fail("remove dir", path, e))
    }

    async fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>, AccountError> {
        let prefix = paths::dir_prefix(path)?;
        let keys = local(keys(&self.name, &prefix))
            .await
            .map_err(|e| fail("list", path, e))?;
        paths::children(path, keys.iter().map(String::as_str))
    }

    /// IndexedDB has no partial write: the chunks are gathered, and stored as one value on
    /// `finish`, so a stream cut short stores nothing.
    async fn create_streaming_writer(
        &self,
        path: &str,
    ) -> Result<Box<dyn AsyncStreamWriter>, AccountError> {
        Ok(Box::new(IdbStream {
            name: self.name.clone(),
            path: path.to_string(),
            key: paths::key(path)?,
            gathered: Vec::new(),
        }))
    }
}

struct IdbStream {
    name: String,
    path: String,
    key: String,
    gathered: Vec<u8>,
}

#[async_trait]
impl AsyncStreamWriter for IdbStream {
    async fn write_chunk(&mut self, data: &[u8]) -> Result<(), AccountError> {
        self.gathered.extend_from_slice(data);
        Ok(())
    }

    async fn finish(self: Box<Self>) -> Result<(), AccountError> {
        let IdbStream {
            name,
            path,
            key,
            gathered,
        } = *self;
        local(put(&name, key, &gathered))
            .await
            .map_err(|e| fail("write", &path, e))
    }
}
