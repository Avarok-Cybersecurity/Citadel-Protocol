//! A record store's slot file in the Origin Private File System, through a sync access handle:
//! reads and writes at an offset, a flush that makes them durable, all synchronous, which is what
//! a record store needs. Browsers give these handles only to dedicated Workers (where the agent
//! runs), and only one at a time per file, so the handles open in this worker are shared and
//! closed with the last slot that holds them.

use super::js::{self, fail, local};
use super::opfs::file;
use crate::backend::kv::SlotFile;
use crate::misc::AccountError;
use async_trait::async_trait;
use citadel_io::wasm::single_threaded::SingleThreaded;
use citadel_kv::{BlockIo, IoError};
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use wasm_bindgen::{JsCast, JsValue};
use web_sys::{FileSystemReadWriteOptions, FileSystemSyncAccessHandle};

thread_local! {
    /// The sync access handles open in this worker, by path, with how many slots hold each.
    static OPEN: RefCell<HashMap<String, (Rc<FileSystemSyncAccessHandle>, usize)>> =
        RefCell::new(HashMap::new());
}

pub(super) struct OpfsSlot {
    path: String,
    handle: SingleThreaded<Rc<FileSystemSyncAccessHandle>>,
}

async fn create(path: &str) -> Result<FileSystemSyncAccessHandle, JsValue> {
    let handle = file(path, true).await?;
    let create = js_sys::Reflect::get(&handle, &JsValue::from_str("createSyncAccessHandle"))?;
    if !create.is_function() {
        return Err(JsValue::from_str(
            "OPFS sync access handles exist only in a dedicated Worker; store accounts there, or in IndexedDB",
        ));
    }
    js::promise(handle.create_sync_access_handle())
        .await?
        .dyn_into()
}

/// The slot file at `path`, its handle shared with any other slot of this worker that holds it.
pub(super) async fn open(path: &str) -> Result<Box<dyn SlotFile>, AccountError> {
    let owned = path.to_string();
    local(async move { open_here(owned).await })
        .await
        .map_err(|e| fail("open slot", path, e))
}

async fn open_here(path: String) -> Result<Box<dyn SlotFile>, JsValue> {
    let shared = OPEN.with(|open| {
        let mut open = open.borrow_mut();
        open.get_mut(&path).map(|(handle, holders)| {
            *holders += 1;
            handle.clone()
        })
    });
    let handle = match shared {
        Some(handle) => handle,
        None => {
            let handle = Rc::new(create(&path).await?);
            let _first =
                OPEN.with(|open| open.borrow_mut().insert(path.clone(), (handle.clone(), 1)));
            handle
        }
    };
    Ok(Box::new(OpfsSlot {
        path,
        handle: SingleThreaded::new(handle),
    }))
}

impl Drop for OpfsSlot {
    fn drop(&mut self) {
        OPEN.with(|open| {
            let mut open = open.borrow_mut();
            let last = open.get_mut(&self.path).is_some_and(|(_, holders)| {
                *holders -= 1;
                *holders == 0
            });
            if last {
                if let Some((handle, _)) = open.remove(&self.path) {
                    handle.close();
                }
            }
        });
    }
}

fn io(op: &str, err: JsValue) -> IoError {
    let detail = err.as_string().unwrap_or_else(|| format!("{err:?}"));
    IoError::new(format!("OPFS slot {op}: {detail}"))
}

fn at(offset: u64) -> FileSystemReadWriteOptions {
    let options = FileSystemReadWriteOptions::new();
    // Exact in an f64 up to 2^53 bytes.
    options.set_at(offset as f64);
    options
}

impl BlockIo for OpfsSlot {
    fn len(&self) -> Result<u64, IoError> {
        self.handle
            .get()
            .get_size()
            .map(|len| len as u64)
            .map_err(|e| io("size", e))
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), IoError> {
        if offset.saturating_add(buf.len() as u64) > self.len()? {
            return Err(IoError::new("OPFS slot read past the end"));
        }
        let read = self
            .handle
            .get()
            .read_with_u8_array_and_options(buf, &at(offset));
        match read.map_err(|e| io("read", e))? as usize == buf.len() {
            true => Ok(()),
            false => Err(IoError::new("OPFS slot read short")),
        }
    }
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), IoError> {
        let written = self
            .handle
            .get()
            .write_with_u8_array_and_options(data, &at(offset));
        match written.map_err(|e| io("write", e))? as usize == data.len() {
            true => Ok(()),
            false => Err(IoError::new("OPFS slot wrote short")),
        }
    }
    fn set_len(&mut self, len: u64) -> Result<(), IoError> {
        self.handle
            .get()
            .truncate_with_f64(len as f64)
            .map_err(|e| io("truncate", e))
    }
    fn flush(&mut self) -> Result<(), IoError> {
        self.handle.get().flush().map_err(|e| io("flush", e))
    }
}

#[async_trait]
impl SlotFile for OpfsSlot {
    /// A sync access handle's flush is durable: nothing is left to settle.
    async fn settle(&mut self) -> Result<(), AccountError> {
        Ok(())
    }

    /// The handle's flush, here: a sync access handle lives in a dedicated Worker, where every
    /// call on it runs, and a browser has no blocking pool.
    async fn settle_truncation(&mut self) -> Result<(), AccountError> {
        self.flush()
            .map_err(|err| AccountError::io(format!("OPFS slot: {}", err.message)))
    }
}
