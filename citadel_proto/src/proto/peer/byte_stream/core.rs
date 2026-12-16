//! The byte stream's state, with no I/O: how much of a write one message carries, the unread rest
//! of the last message received, and how the end of the channel's messages reads.

use super::MAX_STREAM_CHUNK_LEN;
use crate::error::NetworkError;
use citadel_types::crypto::SecBuffer;
use std::fmt::Debug;
use std::io;

/// The most bytes of a write one message carries: at least one, at most [`MAX_STREAM_CHUNK_LEN`].
#[derive(Clone, Copy, Debug)]
pub(crate) struct ChunkLimit(usize);

impl ChunkLimit {
    pub(crate) fn new(max_chunk_len: usize) -> Result<Self, NetworkError> {
        if max_chunk_len == 0 || max_chunk_len > MAX_STREAM_CHUNK_LEN {
            return Err(NetworkError::msg(format!(
                "a byte stream's chunk must be 1..={MAX_STREAM_CHUNK_LEN} bytes, not {max_chunk_len}"
            )));
        }
        Ok(Self(max_chunk_len))
    }

    pub(crate) fn len(self) -> usize {
        self.0
    }

    /// The prefix of `buf` that one message carries.
    pub(crate) fn chunk(self, buf: &[u8]) -> &[u8] {
        &buf[..buf.len().min(self.0)]
    }
}

/// What is left of the last message received. The message stays in its own [`SecBuffer`], which
/// is wiped when it is dropped: once read to its end, or with the stream.
#[derive(Default)]
pub(crate) struct Unread {
    message: Option<SecBuffer>,
    read: usize,
}

impl Unread {
    /// The bytes not yet read.
    pub(crate) fn bytes(&self) -> &[u8] {
        self.message
            .as_ref()
            .map_or(&[][..], |message| &message.as_ref()[self.read..])
    }

    /// Takes the next message. Only once every byte of the last one has been read; an empty
    /// message holds nothing, so it never reads as the stream's end.
    pub(crate) fn hold(&mut self, message: SecBuffer) {
        debug_assert!(self.bytes().is_empty(), "a message replaced unread bytes");
        self.read = 0;
        self.message = (!message.as_ref().is_empty()).then_some(message);
    }

    /// Marks `n` bytes read (at most what is left), and lets the message go once all of it is.
    pub(crate) fn consume(&mut self, n: usize) {
        self.read += n.min(self.bytes().len());
        if self.bytes().is_empty() {
            self.message = None;
            self.read = 0;
        }
    }

    /// Copies what fits of the unread bytes into `dst`, and returns how many it copied.
    pub(crate) fn read_into(&mut self, dst: &mut [u8]) -> usize {
        let n = dst.len().min(self.bytes().len());
        dst[..n].copy_from_slice(&self.bytes()[..n]);
        self.consume(n);
        n
    }
}

/// How a read reads once the channel's messages have ended: end of file, or, when the peer said
/// why it closed the connection, an error naming the reason.
pub(crate) fn end_of_stream<D: Debug>(peer_reason: Option<D>) -> io::Result<()> {
    match peer_reason {
        None => Ok(()),
        Some(reason) => Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            format!("the peer closed the connection: {reason:?}"),
        )),
    }
}

#[cfg(test)]
#[path = "core_tests.rs"]
mod tests;
