//! An object whose bytes are read asynchronously: a browser's stores answer through promises, so
//! they cannot be a [`FixedSizedSource`](super::streaming_crypt_scrambler::FixedSizedSource),
//! which reads where it is called. The scrambler asks for one group at a time, so a source of
//! any size costs the memory of one group.

use async_trait::async_trait;

/// A fixed-size object, read front to back.
#[async_trait]
pub trait AsyncObjectStream: Send + 'static {
    /// The object's whole length in bytes.
    fn length(&self) -> u64;
    /// The next `len` bytes, all of them: an object that ends early is an error.
    async fn next_exact(&mut self, len: usize) -> std::io::Result<Vec<u8>>;
}
