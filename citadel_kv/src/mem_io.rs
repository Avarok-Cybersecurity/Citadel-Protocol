//! A [`BlockIo`] over a byte vector: the reference implementation of the contract, and the image
//! that chunked stores (IndexedDB) build on.

use crate::{BlockIo, IoError};
use alloc::vec::Vec;

/// A file held in memory. `flush` has nothing to make durable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemIo {
    bytes: Vec<u8>,
}

impl MemIo {
    /// A file holding `bytes`.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    /// The file's contents.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

fn span(offset: u64, len: usize) -> Result<(usize, usize), IoError> {
    let start = usize::try_from(offset).map_err(|_| IoError::new("offset exceeds memory"))?;
    let end = start
        .checked_add(len)
        .ok_or_else(|| IoError::new("range exceeds memory"))?;
    Ok((start, end))
}

impl BlockIo for MemIo {
    fn len(&self) -> Result<u64, IoError> {
        Ok(self.bytes.len() as u64)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), IoError> {
        let (start, end) = span(offset, buf.len())?;
        let src = self
            .bytes
            .get(start..end)
            .ok_or_else(|| IoError::new("read past the end of the file"))?;
        buf.copy_from_slice(src);
        Ok(())
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), IoError> {
        let (start, end) = span(offset, data.len())?;
        if self.bytes.len() < end {
            self.bytes.resize(end, 0);
        }
        self.bytes[start..end].copy_from_slice(data);
        Ok(())
    }

    fn set_len(&mut self, len: u64) -> Result<(), IoError> {
        let (len, _) = span(len, 0)?;
        self.bytes.resize(len, 0);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), IoError> {
        Ok(())
    }
}
