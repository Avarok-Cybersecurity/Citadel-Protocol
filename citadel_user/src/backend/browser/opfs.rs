//! [`FileIO`] over the Origin Private File System, in a window or a dedicated Worker.
//!
//! Each write goes through `createWritable()`, whose stream writes a swap file that replaces the
//! old contents only when `close()` resolves: a page killed mid-write leaves the previous file,
//! never half of the new one. Streaming writes hold their stream open until `finish`.

use super::js::{self, fail, local};
use super::paths;
use crate::backend::file_io::{AsyncStreamWriter, DirEntry, FileIO};
use crate::misc::AccountError;
use async_trait::async_trait;
use citadel_io::wasm::single_threaded::SingleThreaded;
use wasm_bindgen::{JsCast, JsValue};
use web_sys::{
    FileSystemDirectoryHandle, FileSystemFileHandle, FileSystemGetDirectoryOptions,
    FileSystemGetFileOptions, FileSystemRemoveOptions, FileSystemWritableFileStream,
};

/// The Origin Private File System, from its root.
pub struct OpfsFileIO;

impl OpfsFileIO {
    pub fn new() -> Self {
        Self
    }
}

impl Default for OpfsFileIO {
    fn default() -> Self {
        Self::new()
    }
}

async fn root() -> Result<FileSystemDirectoryHandle, JsValue> {
    let root = js::promise(js::storage_manager()?.get_directory()).await?;
    root.dyn_into()
}

/// The directory `segments` names, made when `create` (as `mkdir -p` would).
async fn dir(segments: &[&str], create: bool) -> Result<FileSystemDirectoryHandle, JsValue> {
    let mut dir = root().await?;
    let options = FileSystemGetDirectoryOptions::new();
    options.set_create(create);
    for segment in segments {
        let next = dir.get_directory_handle_with_options(segment, &options);
        dir = js::promise(next).await?.dyn_into()?;
    }
    Ok(dir)
}

/// The parent directory of `path` and the name in it.
async fn parent(path: &str, create: bool) -> Result<(FileSystemDirectoryHandle, String), JsValue> {
    let segments = paths::segments(path).map_err(|e| JsValue::from_str(&e.to_string()))?;
    let Some((name, parents)) = segments.split_last() else {
        return Err(JsValue::from_str("an empty path"));
    };
    Ok((dir(parents, create).await?, name.to_string()))
}

async fn file(path: &str, create: bool) -> Result<FileSystemFileHandle, JsValue> {
    let (dir, name) = parent(path, create).await?;
    let options = FileSystemGetFileOptions::new();
    options.set_create(create);
    js::promise(dir.get_file_handle_with_options(&name, &options))
        .await?
        .dyn_into()
}

async fn writable(path: &str) -> Result<FileSystemWritableFileStream, JsValue> {
    js::promise(file(path, true).await?.create_writable())
        .await?
        .dyn_into()
}

/// Queues `data` on `stream`. A stream reads its chunks after `write()` returns, so the chunk is
/// a copy: a view over wasm memory could change under it (and WebKit writes a view's whole
/// buffer, the entire wasm memory, rather than the view).
async fn put(stream: &FileSystemWritableFileStream, data: &[u8]) -> Result<(), JsValue> {
    let chunk = js_sys::Uint8Array::from(data);
    js::promise(stream.write_with_buffer_source(&chunk)?)
        .await
        .map(|_| ())
}

async fn write(path: &str, data: &[u8]) -> Result<(), JsValue> {
    let stream = writable(path).await?;
    put(&stream, data).await?;
    js::promise(stream.close()).await.map(|_| ())
}

async fn read(path: &str) -> Result<Vec<u8>, JsValue> {
    let file: web_sys::File = js::promise(file(path, false).await?.get_file())
        .await?
        .dyn_into()?;
    let buffer = js::promise(file.array_buffer()).await?;
    Ok(js_sys::Uint8Array::new(&buffer).to_vec())
}

async fn remove(path: &str, recursive: bool) -> Result<(), JsValue> {
    let (dir, name) = parent(path, false).await?;
    let options = FileSystemRemoveOptions::new();
    options.set_recursive(recursive);
    js::promise(dir.remove_entry_with_options(&name, &options))
        .await
        .map(|_| ())
}

async fn list(path: &str) -> Result<Vec<DirEntry>, JsValue> {
    let segments = paths::segments(path).map_err(|e| JsValue::from_str(&e.to_string()))?;
    let dir = dir(&segments, true).await?;
    let entries = dir.entries();
    let mut out = Vec::new();
    loop {
        let step = js::promise(entries.next()?).await?;
        let done = js_sys::Reflect::get(&step, &JsValue::from_str("done"))?;
        if done.is_truthy() {
            break;
        }
        let pair: js_sys::Array = js_sys::Reflect::get(&step, &JsValue::from_str("value"))?.into();
        let name = pair.get(0).as_string().unwrap_or_default();
        let is_file = pair.get(1).is_instance_of::<FileSystemFileHandle>();
        out.push(paths::entry(path, &name, is_file));
    }
    Ok(out)
}

#[async_trait]
impl FileIO for OpfsFileIO {
    async fn create_dir_all(&self, path: &str) -> Result<(), AccountError> {
        let segments = paths::segments(path)?;
        local(async move { dir(&segments, true).await.map(|_| ()) })
            .await
            .map_err(|e| fail("mkdir", path, e))
    }

    async fn write_file(&self, path: &str, data: &[u8]) -> Result<(), AccountError> {
        local(write(path, data))
            .await
            .map_err(|e| fail("write", path, e))
    }

    async fn read_file(&self, path: &str) -> Result<Vec<u8>, AccountError> {
        local(read(path)).await.map_err(|e| fail("read", path, e))
    }

    async fn remove_file(&self, path: &str) -> Result<(), AccountError> {
        local(remove(path, false))
            .await
            .map_err(|e| fail("remove", path, e))
    }

    async fn remove_dir_all(&self, path: &str) -> Result<(), AccountError> {
        local(remove(path, true))
            .await
            .map_err(|e| fail("remove dir", path, e))
    }

    async fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>, AccountError> {
        local(list(path)).await.map_err(|e| fail("list", path, e))
    }

    async fn create_streaming_writer(
        &self,
        path: &str,
    ) -> Result<Box<dyn AsyncStreamWriter>, AccountError> {
        let stream = local(writable(path))
            .await
            .map_err(|e| fail("open for writing", path, e))?;
        Ok(Box::new(OpfsStream {
            stream: SingleThreaded::new(stream),
            path: path.to_string(),
        }))
    }
}

struct OpfsStream {
    stream: SingleThreaded<FileSystemWritableFileStream>,
    path: String,
}

#[async_trait]
impl AsyncStreamWriter for OpfsStream {
    async fn write_chunk(&mut self, data: &[u8]) -> Result<(), AccountError> {
        let stream = self.stream.get().clone();
        local(async move { put(&stream, data).await })
            .await
            .map_err(|e| fail("write", &self.path, e))
    }

    async fn finish(self: Box<Self>) -> Result<(), AccountError> {
        let stream = self.stream.get().clone();
        local(async move { js::promise(stream.close()).await })
            .await
            .map(|_| ())
            .map_err(|e| fail("close", &self.path, e))
    }
}
