//! [`FileIO`] over the Origin Private File System, in a window or a dedicated Worker.
//!
//! A write goes through `createWritable()`, and a first write through a partial file moved into
//! place once closed ([`commit`]): a page killed mid-write leaves the previous file or none, never
//! an empty or half-written one. Streaming writes hold their stream open until `finish`.

use super::commit::{self, Folder};
use super::js::{self, fail, local};
use super::opfs_dir::Dir;
use super::opfs_stream::{OpenWrite, OpfsStream};
use super::paths;
use crate::backend::file_io::{AsyncStreamWriter, DirEntry, FileIO, FileStat};
#[cfg(feature = "opfs-sync")]
use crate::backend::kv::SlotFile;
use crate::misc::AccountError;
use async_trait::async_trait;
use wasm_bindgen::{JsCast, JsValue};
use web_sys::{
    FileSystemDirectoryHandle, FileSystemFileHandle, FileSystemGetDirectoryOptions,
    FileSystemGetFileOptions, FileSystemRemoveOptions,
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

pub(super) async fn file(path: &str, create: bool) -> Result<FileSystemFileHandle, JsValue> {
    let (dir, name) = parent(path, create).await?;
    let options = FileSystemGetFileOptions::new();
    options.set_create(create);
    js::promise(dir.get_file_handle_with_options(&name, &options))
        .await?
        .dyn_into()
}

/// The directory `path` is in, and a write to it begun there.
async fn begin(path: &str) -> Result<OpenWrite, JsValue> {
    let (dir, name) = parent(path, true).await?;
    let dir = Dir(dir);
    let pending = commit::begin(&dir, &name).await?;
    Ok((dir, pending))
}

async fn write(path: &str, data: &[u8]) -> Result<(), JsValue> {
    let (dir, name) = parent(path, true).await?;
    commit::write(&Dir(dir), &name, data).await
}

/// The file at `path` as it is now: a snapshot that a later write does not change.
async fn snapshot(path: &str) -> Result<web_sys::File, JsValue> {
    js::promise(file(path, false).await?.get_file())
        .await?
        .dyn_into()
}

async fn bytes_of(blob: &web_sys::Blob) -> Result<Vec<u8>, JsValue> {
    let buffer = js::promise(blob.array_buffer()).await?;
    Ok(js_sys::Uint8Array::new(&buffer).to_vec())
}

async fn read(path: &str) -> Result<Vec<u8>, JsValue> {
    let file = snapshot(path).await?;
    bytes_of(&file).await
}

async fn read_range(path: &str, offset: u64, len: usize) -> Result<Vec<u8>, JsValue> {
    let end = offset.saturating_add(len as u64);
    let file = snapshot(path).await?;
    // `slice` stops at the end of the file. A length is exact in an f64 up to 2^53.
    bytes_of(&file.slice_with_f64_and_f64(offset as f64, end as f64)?).await
}

async fn stat(path: &str) -> Result<FileStat, JsValue> {
    let file = snapshot(path).await?;
    Ok(FileStat {
        len: file.size() as u64,
        modified_ms: Some(file.last_modified() as u64),
    })
}

async fn exists(path: &str) -> Result<bool, JsValue> {
    let (folder, name) = match parent(path, false).await {
        Err(err) if js::is_named(&err, "NotFoundError") => return Ok(false),
        found => found?,
    };
    match Dir(folder).holds(&name).await {
        // A directory has the name.
        Err(err) if js::is_named(&err, "TypeMismatchError") => Ok(true),
        held => held,
    }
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
        let write = local(begin(path))
            .await
            .map_err(|e| fail("open for writing", path, e))?;
        Ok(Box::new(OpfsStream::new(write, path)))
    }

    async fn stat(&self, path: &str) -> Result<FileStat, AccountError> {
        local(stat(path)).await.map_err(|e| fail("stat", path, e))
    }

    async fn exists(&self, path: &str) -> Result<bool, AccountError> {
        local(exists(path))
            .await
            .map_err(|e| fail("look for", path, e))
    }

    async fn read_range(
        &self,
        path: &str,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, AccountError> {
        local(read_range(path, offset, len))
            .await
            .map_err(|e| fail("read", path, e))
    }

    #[cfg(feature = "opfs-sync")]
    async fn open_slot(&self, path: &str) -> Result<Box<dyn SlotFile>, AccountError> {
        super::opfs_slot::open(path).await
    }

    async fn available_bytes(&self) -> Result<Option<u64>, AccountError> {
        local(js::available_bytes())
            .await
            .map_err(|e| fail("estimate", "", e))
    }
}
