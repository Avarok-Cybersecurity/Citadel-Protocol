//! Moving a whole file store to another (IndexedDB to OPFS in a browser), once, verified, with the
//! source kept until the next good start.
//!
//! The target is marked `in progress` before anything is copied and `done` only once every file
//! reads back equal. A copy cut short leaves the in-progress mark, and the next attempt starts the
//! target over. A target that holds files but no mark is someone's store, and is never written.

use crate::backend::file_io::{FileIO, PARTIAL_WRITE_EXTENSION};
use crate::misc::AccountError;

/// Marks a target being filled.
pub const COPY_IN_PROGRESS: &str = ".store-copy-in-progress";
/// Marks a target filled and verified; it stays as the record of where the store came from.
pub const COPY_DONE: &str = ".store-copy-done";
/// The size of the pieces files are copied and compared in.
const PIECE: usize = 1 << 20;

/// What [`copy_file_store`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreCopy {
    /// Every file copied and read back equal; start on the target.
    Copied { files: usize, bytes: u64 },
    /// An earlier start copied it already; start on the target.
    AlreadyCopied,
    /// Nothing usable was copied; start on the source this time. The reason is reported.
    StayOnSource(String),
}

/// Whether `name` is in `home`, which may not exist.
async fn marked(io: &dyn FileIO, home: &str, name: &str) -> Result<bool, AccountError> {
    Ok(io.exists(home).await? && io.exists(&join(home, name)).await?)
}

fn join(home: &str, rel: &str) -> String {
    format!("{}/{}", home.trim_end_matches(['/', '\\']), rel)
}

/// Every file under `home`, as paths relative to it, except writes cut short.
async fn files(io: &dyn FileIO, home: &str) -> Result<Vec<String>, AccountError> {
    let root = home.trim_end_matches(['/', '\\']);
    let (mut out, mut dirs) = (Vec::new(), vec![root.to_string()]);
    while let Some(dir) = dirs.pop() {
        for entry in io.read_dir(&dir).await? {
            match (entry.is_file, entry.extension.as_deref()) {
                (false, _) => dirs.push(entry.path),
                (true, Some(PARTIAL_WRITE_EXTENSION)) => {}
                (true, _) => {
                    let rel = entry.path[root.len()..].trim_start_matches(['/', '\\']);
                    out.push(rel.replace('\\', "/"));
                }
            }
        }
    }
    out.sort();
    Ok(out)
}

/// Copies the store under `from_home` in `from` to `to_home` in `to`, unless done already.
pub async fn copy_file_store(
    from: &dyn FileIO,
    from_home: &str,
    to: &dyn FileIO,
    to_home: &str,
) -> Result<StoreCopy, AccountError> {
    if marked(to, to_home, COPY_DONE).await? {
        return Ok(StoreCopy::AlreadyCopied);
    }
    let restarting = marked(to, to_home, COPY_IN_PROGRESS).await?;
    if to.exists(to_home).await? && !restarting && !files(to, to_home).await?.is_empty() {
        return Ok(StoreCopy::StayOnSource(format!(
            "{to_home} already holds a store"
        )));
    }
    if restarting {
        to.remove_dir_all(to_home).await?;
    }
    to.create_dir_all(to_home).await?;
    to.write_file(&join(to_home, COPY_IN_PROGRESS), &[1])
        .await?;
    match copy_all(from, from_home, to, to_home).await {
        Ok((files, bytes)) => {
            to.write_file(&join(to_home, COPY_DONE), &[1]).await?;
            to.remove_file(&join(to_home, COPY_IN_PROGRESS)).await?;
            Ok(StoreCopy::Copied { files, bytes })
        }
        Err(err) => {
            log::error!(target: "citadel", "The store at {from_home} did not copy to {to_home} ({err}); staying on it this start");
            to.remove_dir_all(to_home).await?;
            Ok(StoreCopy::StayOnSource(err.to_string()))
        }
    }
}

async fn copy_all(
    from: &dyn FileIO,
    from_home: &str,
    to: &dyn FileIO,
    to_home: &str,
) -> Result<(usize, u64), AccountError> {
    let names = files(from, from_home).await?;
    let mut bytes = 0;
    for rel in &names {
        let (source, target) = (join(from_home, rel), join(to_home, rel));
        if let Some((dir, _)) = target.rsplit_once('/') {
            to.create_dir_all(dir).await?;
        }
        let len = from.stat(&source).await?.len;
        let mut writer = to.create_streaming_writer(&target).await?;
        let mut at = 0;
        while at < len {
            let piece = from.read_range(&source, at, PIECE).await?;
            if piece.is_empty() {
                return Err(AccountError::io(format!(
                    "{source} ended at {at} of {len} bytes"
                )));
            }
            writer.write_chunk(&piece).await?;
            at += piece.len() as u64;
        }
        writer.finish().await?;
        verify(from, &source, to, &target, len).await?;
        bytes += len;
    }
    Ok((names.len(), bytes))
}

async fn verify(
    from: &dyn FileIO,
    source: &str,
    to: &dyn FileIO,
    target: &str,
    len: u64,
) -> Result<(), AccountError> {
    if to.stat(target).await?.len != len {
        return Err(AccountError::io(format!(
            "{target} is not as long as {source}"
        )));
    }
    let mut at = 0;
    while at < len {
        let (a, b) = (
            from.read_range(source, at, PIECE).await?,
            to.read_range(target, at, PIECE).await?,
        );
        if a != b || a.is_empty() {
            return Err(AccountError::io(format!(
                "{target} differs from {source} at {at}"
            )));
        }
        at += a.len() as u64;
    }
    Ok(())
}

/// After a good start on the target: removes the source. Only once the target is marked done.
pub async fn finish_file_store_copy(
    from: &dyn FileIO,
    from_home: &str,
    to: &dyn FileIO,
    to_home: &str,
) -> Result<bool, AccountError> {
    if !marked(to, to_home, COPY_DONE).await? || !from.exists(from_home).await? {
        return Ok(false);
    }
    from.remove_dir_all(from_home).await?;
    Ok(true)
}
