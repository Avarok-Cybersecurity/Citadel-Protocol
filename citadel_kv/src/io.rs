//! The I/O boundary: everything the store reads or writes goes through [`BlockIo`].

use crate::IoError;

/// One random-access file. Implementations: an in-memory image ([`crate::MemIo`]), and, behind
/// features of the crates that own those platforms, std files, OPFS sync access handles and
/// IndexedDB chunk images.
///
/// Writes take `&mut self`: the store is single-writer by construction, so implementations need
/// no locking of their own.
// A file's emptiness is never asked; `len` is its size, as in `std::fs::Metadata::len`.
#[allow(clippy::len_without_is_empty)]
pub trait BlockIo {
    /// The file's length in bytes.
    fn len(&self) -> Result<u64, IoError>;
    /// Fills `buf` from `offset`. Reading past the end is an error, never a short read.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), IoError>;
    /// Writes `data` at `offset`, growing the file if needed (any gap reads as zeros).
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), IoError>;
    /// Truncates or extends the file to `len`; extension reads as zeros.
    fn set_len(&mut self, len: u64) -> Result<(), IoError>;
    /// A durability barrier: every write before it is durable once it returns.
    fn flush(&mut self) -> Result<(), IoError>;
}
