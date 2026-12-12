//! How a write reaches its file in the Origin Private File System, kept apart from the browser
//! calls so that it is tested natively.
//!
//! `createWritable()` writes a swap file that replaces the old contents only at `close()`, so a
//! rewrite cut short leaves the previous file. A first write has no such guard: the handle that
//! `createWritable()` needs creates the file, listed and empty, before a byte is written, and a
//! worker killed before `close()` leaves it so. A first write therefore goes to a partial file
//! beside its destination and is moved onto it after `close()`; until the move the destination
//! does not exist, and the partial file's extension ([`PARTIAL_WRITE_EXTENSION`](crate::backend::file_io::PARTIAL_WRITE_EXTENSION)) is one no
//! loader reads. The move is `FileSystemHandle.move(directory, name)`, the form both Chromium and
//! WebKit take, and a rename within one directory.

use crate::backend::file_io::partial_write_name;
use async_trait::async_trait;

/// A directory of an OPFS-like store: what [`begin`], [`put`] and [`commit`] ask of it.
#[async_trait(?Send)]
pub(crate) trait Folder {
    /// An open writable stream.
    type Stream;
    type Error;
    /// Whether a file called `name` exists.
    async fn holds(&self, name: &str) -> Result<bool, Self::Error>;
    /// A writable stream over the file `name`, which is created (empty, at once) if absent.
    async fn open(&self, name: &str) -> Result<Self::Stream, Self::Error>;
    /// Queues `data` on `stream`.
    async fn put(&self, stream: &Self::Stream, data: &[u8]) -> Result<(), Self::Error>;
    /// Closes `stream`: only now does what was put reach its file.
    async fn close(&self, stream: Self::Stream) -> Result<(), Self::Error>;
    /// Gives `stream` up: nothing put on it reaches its file.
    async fn discard(&self, stream: Self::Stream) -> Result<(), Self::Error>;
    /// Removes the file `name`.
    async fn remove(&self, name: &str) -> Result<(), Self::Error>;
    /// Moves the file `from` onto `to`, in this directory.
    async fn rename(&self, from: &str, to: &str) -> Result<(), Self::Error>;
}

/// A write to `name` in progress.
pub(crate) struct Pending<S> {
    stream: S,
    name: String,
    /// The partial file a first write is filling, to be moved onto `name` once closed.
    partial: Option<String>,
}

#[cfg(all(feature = "browser-storage", target_family = "wasm"))]
impl<S> Pending<S> {
    pub(crate) fn into_stream(self) -> S {
        self.stream
    }
}

/// Opens a write to `name` in `folder`.
pub(crate) async fn begin<F: Folder>(
    folder: &F,
    name: &str,
) -> Result<Pending<F::Stream>, F::Error> {
    let partial = match folder.holds(name).await? {
        true => None,
        // Two writes may start on one new file; each has a partial file of its own.
        false => Some(partial_write_name()),
    };
    let stream = folder.open(partial.as_deref().unwrap_or(name)).await?;
    Ok(Pending {
        stream,
        name: name.to_string(),
        partial,
    })
}

/// Queues `data` on the write `pending`.
pub(crate) async fn put<F: Folder>(
    folder: &F,
    pending: &Pending<F::Stream>,
    data: &[u8],
) -> Result<(), F::Error> {
    folder.put(&pending.stream, data).await
}

/// Finishes the write `pending`: closes it, and moves a first write onto its name.
pub(crate) async fn commit<F: Folder>(
    folder: &F,
    pending: Pending<F::Stream>,
) -> Result<(), F::Error> {
    folder.close(pending.stream).await?;
    match pending.partial {
        Some(partial) => folder.rename(&partial, &pending.name).await,
        None => Ok(()),
    }
}

/// Gives up the write `pending`: what `name` held before stays, and nothing else.
pub(crate) async fn abort<F: Folder>(
    folder: &F,
    pending: Pending<F::Stream>,
) -> Result<(), F::Error> {
    folder.discard(pending.stream).await?;
    match pending.partial {
        Some(partial) => folder.remove(&partial).await,
        None => Ok(()),
    }
}

/// `data` written to `name` in `folder`, all at once.
pub(crate) async fn write<F: Folder>(folder: &F, name: &str, data: &[u8]) -> Result<(), F::Error> {
    let pending = begin(folder, name).await?;
    put(folder, &pending, data).await?;
    commit(folder, pending).await
}

#[cfg(test)]
#[path = "commit_tests.rs"]
mod tests;
