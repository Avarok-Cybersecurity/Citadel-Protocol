//! A record store's slot, settled into the database: its changed chunks and its manifest in one
//! transaction, so the slot in the database is the slot before the settle or after it.

use super::super::idb_manifest::{Manifest, Stored};
use super::writing;
use js_sys::Uint8Array;
use wasm_bindgen::JsValue;

/// Stores `chunks` (index, bytes) of `manifest`'s slot at `key`, drops its chunks from `keep` on,
/// and names it by `manifest`. Whatever else held `key` goes.
pub(in super::super) async fn put_slot(
    name: &str,
    key: &str,
    manifest: &Manifest,
    chunks: Vec<(u64, Vec<u8>)>,
    keep: u64,
) -> Result<(), JsValue> {
    let value = manifest.to_js()?;
    writing(name, |tx| async move {
        match tx.get(key).await? {
            Some(Stored::Chunked(held)) if held.id == manifest.id => {
                let past = manifest.all_chunks_from(keep)?;
                let _dropped = tx.store.delete(past.as_ref())?;
            }
            _ => tx.remove(key).await?,
        }
        for (index, bytes) in chunks {
            tx.put(
                &manifest.chunk_key(index),
                &Uint8Array::from(bytes.as_slice()),
            )?;
        }
        tx.put(&JsValue::from_str(key), &value)
    })
    .await
}
