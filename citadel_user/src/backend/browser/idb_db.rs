//! The IndexedDB database behind [`IdbFileIO`](super::IdbFileIO), one transaction a call.
//!
//! One object store holds every file, under its path (`paths::key`). A file written whole is its
//! bytes. A file written as a stream is a [`Manifest`], and its bytes are chunks under
//! `[manifest id, index]`: array keys sort after every string, so no listing sees them. The
//! chunks go when the manifest does, in the same transaction.

use super::idb_manifest::{Manifest, Stored, CHUNK};

#[path = "idb_db_slot.rs"]
mod slot;
use super::js;
use js_sys::{Array, Uint8Array};
pub(super) use slot::put_slot;
use wasm_bindgen::{JsCast, JsValue};
use web_sys::{IdbDatabase, IdbKeyRange, IdbObjectStore, IdbTransaction, IdbTransactionMode};

const STORE: &str = "files";
const VERSION: u32 = 1;
/// Above every character a path segment holds, so `[prefix, prefix + HIGH)` spans a directory.
const HIGH: char = '\u{10FFFF}';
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

/// One transaction over the store, and the connection it runs on.
struct Tx {
    db: IdbDatabase,
    tx: IdbTransaction,
    store: IdbObjectStore,
}

impl Tx {
    async fn begin(name: &str, mode: IdbTransactionMode) -> Result<Self, JsValue> {
        let db = open(name).await?;
        let tx = db.transaction_with_str_and_mode(STORE, mode)?;
        let store = tx.object_store(STORE)?;
        Ok(Self { db, tx, store })
    }

    async fn get(&self, key: &str) -> Result<Option<Stored>, JsValue> {
        Stored::read(js::request(&self.store.get(&JsValue::from_str(key))?).await?)
    }

    /// Removes the file at `key`, with its chunks.
    async fn remove(&self, key: &str) -> Result<(), JsValue> {
        if let Some(Stored::Chunked(manifest)) = self.get(key).await? {
            let _chunks = self.store.delete(manifest.all_chunks()?.as_ref())?;
        }
        let _file = self.store.delete(&JsValue::from_str(key))?;
        Ok(())
    }

    fn put(&self, key: &JsValue, value: &JsValue) -> Result<(), JsValue> {
        self.store.put_with_key(value, key).map(drop)
    }

    async fn keys(&self, prefix: &str) -> Result<Vec<String>, JsValue> {
        let request = match under(prefix)? {
            Some(range) => self.store.get_all_keys_with_key(&range)?,
            None => self.store.get_all_keys()?,
        };
        let found: Array = js::request(&request).await?.dyn_into()?;
        Ok(found.iter().filter_map(|key| key.as_string()).collect())
    }
}

impl Drop for Tx {
    /// Closing lets the transaction finish; nothing new starts on the connection.
    fn drop(&mut self) {
        self.db.close();
    }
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

/// Runs `work` in one transaction, which leaves nothing behind unless all of it succeeds.
async fn writing<F>(name: &str, work: impl FnOnce(std::rc::Rc<Tx>) -> F) -> Result<(), JsValue>
where
    F: std::future::Future<Output = Result<(), JsValue>>,
{
    let tx = std::rc::Rc::new(Tx::begin(name, IdbTransactionMode::Readwrite).await?);
    if let Err(err) = work(tx.clone()).await {
        // A request that failed has aborted it already, and aborting twice is an error.
        let _already = tx.tx.abort();
        return Err(err);
    }
    js::committed(&tx.tx).await
}

/// Stores `data` as the whole file `key`.
pub(super) async fn put_whole(name: &str, key: String, data: &[u8]) -> Result<(), JsValue> {
    let value = Uint8Array::from(data);
    writing(name, |tx| async move {
        tx.remove(&key).await?;
        tx.put(&JsValue::from_str(&key), &value)
    })
    .await
}

/// Stores `data` as the chunks of `manifest` from `first` on.
pub(super) async fn put_chunks(
    name: &str,
    manifest: &Manifest,
    first: u64,
    data: &[u8],
) -> Result<(), JsValue> {
    writing(name, |tx| async move {
        for (index, chunk) in (first..).zip(data.chunks(CHUNK)) {
            tx.put(&manifest.chunk_key(index), &Uint8Array::from(chunk))?;
        }
        Ok(())
    })
    .await
}

/// Names `manifest`'s chunks as the file `key`, in place of what was there. `partial`, the key
/// that named them while they were written, goes.
pub(super) async fn put_manifest(
    name: &str,
    key: &str,
    partial: Option<&str>,
    manifest: &Manifest,
) -> Result<(), JsValue> {
    let value = manifest.to_js()?;
    writing(name, |tx| async move {
        tx.remove(key).await?;
        if let Some(partial) = partial {
            let _only_the_name = tx.store.delete(&JsValue::from_str(partial))?;
        }
        tx.put(&JsValue::from_str(key), &value)
    })
    .await
}

pub(super) async fn get(name: &str, key: &str) -> Result<Option<Stored>, JsValue> {
    Tx::begin(name, IdbTransactionMode::Readonly)
        .await?
        .get(key)
        .await
}

/// The `len` bytes from `offset` of the file `manifest` names, or those before its end.
pub(super) async fn read_chunks(
    name: &str,
    manifest: &Manifest,
    offset: u64,
    len: usize,
) -> Result<Vec<u8>, JsValue> {
    let end = offset.saturating_add(len as u64).min(manifest.len);
    if offset >= end {
        return Ok(Vec::new());
    }
    let chunk = manifest.chunk;
    let (first, past) = (offset / chunk, end.div_ceil(chunk));
    let tx = Tx::begin(name, IdbTransactionMode::Readonly).await?;
    let range = manifest.chunks(first, past)?;
    let found: Array = js::request(&tx.store.get_all_with_key(&range)?)
        .await?
        .dyn_into()?;
    let mut out = Vec::with_capacity((end - offset) as usize);
    for (index, value) in (first..).zip(found.iter()) {
        let bytes: Uint8Array = value.dyn_into()?;
        let start = index * chunk;
        let from = offset.saturating_sub(start) as u32;
        let to = (end - start).min(chunk) as u32;
        out.extend(bytes.subarray(from, to).to_vec());
    }
    match out.len() as u64 == end - offset {
        true => Ok(out),
        false => Err(JsValue::from_str("the stored file has lost a chunk")),
    }
}

/// Deletes the file `key`, and every file under it when `prefix` is given.
pub(super) async fn delete(name: &str, key: String, prefix: Option<String>) -> Result<(), JsValue> {
    writing(name, |tx| async move {
        if let Some(prefix) = prefix {
            for under in tx.keys(&prefix).await? {
                tx.remove(&under).await?;
            }
        }
        tx.remove(&key).await
    })
    .await
}

pub(super) async fn keys(name: &str, prefix: &str) -> Result<Vec<String>, JsValue> {
    Tx::begin(name, IdbTransactionMode::Readonly)
        .await?
        .keys(prefix)
        .await
}
