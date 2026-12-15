//! A record store's slot file in IndexedDB: held whole in memory, read and written there, and
//! settled into the database as the chunks a commit changed plus the slot's manifest, in one
//! transaction. A flush is a barrier in memory only; the settle that follows every commit is what
//! makes it durable, slot by slot, the slot in force first.

use super::idb_db as db;
use super::idb_manifest::{Manifest, Stored, SLOT_CHUNK};
use super::js::{fail, local};
use super::paths;
use crate::backend::kv::SlotFile;
use crate::misc::AccountError;
use async_trait::async_trait;
use citadel_kv::{BlockIo, IoError};
use std::collections::BTreeSet;
use wasm_bindgen::JsValue;

pub(super) struct IdbSlot {
    name: String,
    path: String,
    key: String,
    manifest: Manifest,
    image: Vec<u8>,
    /// The chunks changed since the last settle; and whether the length did.
    dirty: BTreeSet<u64>,
    resized: bool,
}

const CHUNK: u64 = SLOT_CHUNK as u64;

async fn load(name: &str, key: &str) -> Result<(Manifest, Vec<u8>, bool), JsValue> {
    let fresh = Manifest::begin(SLOT_CHUNK);
    Ok(match db::get(name, key).await? {
        None => (fresh, Vec::new(), false),
        Some(Stored::Whole(bytes)) => (fresh, bytes.to_vec(), true),
        Some(Stored::Chunked(held)) => {
            let len =
                usize::try_from(held.len).map_err(|_| JsValue::from_str("a slot too large"))?;
            let image = db::read_chunks(name, &held, 0, len).await?;
            match held.chunk == CHUNK {
                true => (held, image, false),
                // Another chunk length: rewritten whole, under a new id, at the next settle.
                false => (fresh, image, true),
            }
        }
    })
}

/// The slot at `path` in the database `name`.
pub(super) async fn open(name: &str, path: &str) -> Result<Box<dyn SlotFile>, AccountError> {
    let key = paths::key(path)?;
    let (db_name, db_key) = (name.to_string(), key.clone());
    let (manifest, image, rewrite) = local(async move { load(&db_name, &db_key).await })
        .await
        .map_err(|e| fail("open slot", path, e))?;
    let dirty = match rewrite {
        true => (0..(image.len() as u64).div_ceil(CHUNK)).collect(),
        false => BTreeSet::new(),
    };
    let (name, path) = (name.to_string(), path.to_string());
    Ok(Box::new(IdbSlot {
        name,
        path,
        key,
        manifest,
        image,
        dirty,
        resized: rewrite,
    }))
}

impl IdbSlot {
    fn touch(&mut self, from: u64, to: u64) {
        if to > from {
            self.dirty.extend(from / CHUNK..=(to - 1) / CHUNK);
        }
    }
}

impl BlockIo for IdbSlot {
    fn len(&self) -> Result<u64, IoError> {
        Ok(self.image.len() as u64)
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), IoError> {
        let start = usize::try_from(offset).map_err(|_| IoError::new("an offset past memory"))?;
        let bytes = start
            .checked_add(buf.len())
            .and_then(|end| self.image.get(start..end));
        buf.copy_from_slice(bytes.ok_or_else(|| IoError::new("IndexedDB slot read past the end"))?);
        Ok(())
    }
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), IoError> {
        let start = usize::try_from(offset).map_err(|_| IoError::new("an offset past memory"))?;
        let end = start + data.len();
        if end > self.image.len() {
            self.image.resize(end, 0);
            self.resized = true;
        }
        self.image[start..end].copy_from_slice(data);
        self.touch(offset, end as u64);
        Ok(())
    }
    fn set_len(&mut self, len: u64) -> Result<(), IoError> {
        let old = self.image.len() as u64;
        self.image.resize(
            usize::try_from(len).map_err(|_| IoError::new("a length past memory"))?,
            0,
        );
        self.resized |= old != len;
        match len < old {
            // The chunk the file now ends in holds fewer bytes.
            true if !len.is_multiple_of(CHUNK) => self.touch(len - 1, len),
            true => {}
            false => self.touch(old, len),
        }
        self.dirty.retain(|index| *index < len.div_ceil(CHUNK));
        Ok(())
    }
    fn flush(&mut self) -> Result<(), IoError> {
        Ok(())
    }
}

#[async_trait]
impl SlotFile for IdbSlot {
    async fn settle(&mut self) -> Result<(), AccountError> {
        if self.dirty.is_empty() && !self.resized {
            return Ok(());
        }
        let len = self.image.len() as u64;
        let chunks: Vec<(u64, Vec<u8>)> = self
            .dirty
            .iter()
            .map(|index| {
                let start = (index * CHUNK) as usize;
                let end = (start + SLOT_CHUNK).min(self.image.len());
                (*index, self.image[start..end].to_vec())
            })
            .collect();
        self.manifest.len = len;
        self.manifest.modified_ms = js_sys::Date::now() as u64;
        let manifest = Manifest {
            id: self.manifest.id.clone(),
            ..self.manifest
        };
        let (name, key) = (self.name.clone(), self.key.clone());
        let keep = len.div_ceil(CHUNK);
        local(async move { db::put_slot(&name, &key, &manifest, chunks, keep).await })
            .await
            .map_err(|e| fail("settle slot", &self.path, e))?;
        self.dirty.clear();
        self.resized = false;
        Ok(())
    }

    /// An image's truncation is durable once `settle` has committed it, as every change is.
    async fn settle_truncation(&mut self) -> Result<(), AccountError> {
        self.settle().await
    }
}
