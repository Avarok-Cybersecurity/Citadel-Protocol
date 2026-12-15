//! A slot on the host's filesystem: positioned reads and writes on one open file, and
//! `sync_data` as the durability barrier.

use crate::{BlockIo, IoError};
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

/// One slot file, held open for the store's lifetime.
#[derive(Debug)]
pub struct FileSlot {
    file: File,
    path: PathBuf,
}

impl FileSlot {
    /// Opens the slot file at `path`, creating it empty if it does not exist.
    pub fn open(path: impl AsRef<Path>) -> std::io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)?;
        Ok(Self { file, path })
    }

    /// Another handle to the same open file, so that a barrier can be taken on another thread.
    pub fn try_clone(&self) -> std::io::Result<Self> {
        Ok(Self {
            file: self.file.try_clone()?,
            path: self.path.clone(),
        })
    }

    fn fail(&self, op: &str, err: std::io::Error) -> IoError {
        IoError::new(std::format!("{op} {}: {err}", self.path.display()))
    }
}

#[cfg(unix)]
fn read_exact_at(file: &File, buf: &mut [u8], offset: u64) -> std::io::Result<()> {
    std::os::unix::fs::FileExt::read_exact_at(file, buf, offset)
}

#[cfg(unix)]
fn write_all_at(file: &File, data: &[u8], offset: u64) -> std::io::Result<()> {
    std::os::unix::fs::FileExt::write_all_at(file, data, offset)
}

#[cfg(windows)]
fn read_exact_at(file: &File, mut buf: &mut [u8], mut offset: u64) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        match file.seek_read(buf, offset)? {
            0 => return Err(std::io::ErrorKind::UnexpectedEof.into()),
            n => (buf, offset) = (&mut buf[n..], offset + n as u64),
        }
    }
    Ok(())
}

#[cfg(windows)]
fn write_all_at(file: &File, mut data: &[u8], mut offset: u64) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !data.is_empty() {
        match file.seek_write(data, offset)? {
            0 => return Err(std::io::ErrorKind::WriteZero.into()),
            n => (data, offset) = (&data[n..], offset + n as u64),
        }
    }
    Ok(())
}

impl BlockIo for FileSlot {
    fn len(&self) -> Result<u64, IoError> {
        let meta = self.file.metadata().map_err(|e| self.fail("stat", e))?;
        Ok(meta.len())
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), IoError> {
        read_exact_at(&self.file, buf, offset).map_err(|e| self.fail("read", e))
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), IoError> {
        write_all_at(&self.file, data, offset).map_err(|e| self.fail("write", e))
    }

    fn set_len(&mut self, len: u64) -> Result<(), IoError> {
        self.file.set_len(len).map_err(|e| self.fail("truncate", e))
    }

    fn flush(&mut self) -> Result<(), IoError> {
        self.file.sync_data().map_err(|e| self.fail("sync", e))
    }
}
