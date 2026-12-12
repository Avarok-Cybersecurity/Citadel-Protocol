//! A directory of the Origin Private File System, as [`commit`] writes into it.

use super::commit::{Folder, Pending};
use super::js;
use async_trait::async_trait;
use js_sys::Reflect;
use wasm_bindgen::{JsCast, JsValue};
use web_sys::{
    FileSystemDirectoryHandle, FileSystemFileHandle, FileSystemGetFileOptions,
    FileSystemWritableFileStream,
};

/// Queues `data` on `stream`. A stream reads its chunks after `write()` returns, so the chunk is
/// a copy: a view over wasm memory could change under it (and WebKit writes a view's whole
/// buffer, the entire wasm memory, rather than the view).
async fn put(stream: &FileSystemWritableFileStream, data: &[u8]) -> Result<(), JsValue> {
    let chunk = js_sys::Uint8Array::from(data);
    js::promise(stream.write_with_buffer_source(&chunk)?)
        .await
        .map(|_| ())
}

impl Pending<FileSystemWritableFileStream> {
    /// Lets the file go without waiting for the browser to say it did.
    pub(super) fn release(self) {
        let released = wasm_bindgen_futures::JsFuture::from(self.into_stream().abort());
        wasm_bindgen_futures::spawn_local(async move {
            // It may have failed already, which lets the file go too.
            let _released = released.await;
        });
    }
}

/// A directory handle.
pub(super) struct Dir(pub(super) FileSystemDirectoryHandle);

#[async_trait(?Send)]
impl Folder for Dir {
    type Stream = FileSystemWritableFileStream;
    type Error = JsValue;

    async fn holds(&self, name: &str) -> Result<bool, JsValue> {
        match js::promise(self.0.get_file_handle(name)).await {
            Ok(_) => Ok(true),
            Err(err) if js::is_named(&err, "NotFoundError") => Ok(false),
            Err(err) => Err(err),
        }
    }

    async fn open(&self, name: &str) -> Result<FileSystemWritableFileStream, JsValue> {
        let options = FileSystemGetFileOptions::new();
        options.set_create(true);
        let handle: FileSystemFileHandle =
            js::promise(self.0.get_file_handle_with_options(name, &options))
                .await?
                .dyn_into()?;
        js::promise(handle.create_writable()).await?.dyn_into()
    }

    async fn put(&self, stream: &FileSystemWritableFileStream, data: &[u8]) -> Result<(), JsValue> {
        put(stream, data).await
    }

    async fn close(&self, stream: FileSystemWritableFileStream) -> Result<(), JsValue> {
        js::promise(stream.close()).await.map(|_| ())
    }

    async fn discard(&self, stream: FileSystemWritableFileStream) -> Result<(), JsValue> {
        js::promise(stream.abort()).await.map(|_| ())
    }

    async fn remove(&self, name: &str) -> Result<(), JsValue> {
        js::promise(self.0.remove_entry(name)).await.map(|_| ())
    }

    /// `move(directory, name)`: WebKit refuses the one-argument `move(name)` Chromium also takes.
    async fn rename(&self, from: &str, to: &str) -> Result<(), JsValue> {
        let handle = js::promise(self.0.get_file_handle(from)).await?;
        let moved = Reflect::get(&handle, &JsValue::from_str("move"))?
            .dyn_into::<js_sys::Function>()
            .map_err(|_| {
                JsValue::from_str(
                    "this browser's OPFS has no FileSystemHandle.move, so it cannot write a new \
                     file atomically: use the IndexedDB store",
                )
            })?;
        let done = moved.call2(&handle, &self.0, &JsValue::from_str(to))?;
        js::promise(done.dyn_into()?).await.map(|_| ())
    }
}
