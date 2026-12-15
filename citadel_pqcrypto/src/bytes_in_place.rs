//! In-place buffer operations with window-based access control.
//!
//! This module provides utilities for performing memory-efficient and secure
//! in-place buffer operations. It features:
//!
//! - Window-based buffer access control
//! - Zero-copy buffer manipulation
//! - Support for both `Vec<u8>` and `BytesMut` types
//! - Memory-safe buffer operations
//!
//! # Examples
//!
//! ```
//! use citadel_pqcrypto::bytes_in_place::{AeadBuffer, InPlaceBuffer, EzBuffer};
//!
//! // Create a buffer with window-based access
//! let mut data = vec![0u8; 32];
//! let window = 0..16;
//! let mut buffer = InPlaceBuffer::new(&mut data, window).unwrap();
//!
//! // Perform operations only on the windowed portion
//! buffer.append(&[1, 2, 3]).unwrap();
//!
//! // Use EzBuffer trait for efficient operations
//! let mut buf = vec![0u8; 32];
//! let second_half = buf.split_off(16);
//! ```
//!
//! # Security Considerations
//!
//! - All buffer operations are bounds-checked
//! - Window-based access prevents buffer overflow
//! - In-place operations minimize data copying
use std::ops::Range;

use bytes::{BufMut, BytesMut};
use citadel_types::errors::Error;

/// A buffer an AEAD seals or opens in place: the bytes, room to append what the cipher adds, and a
/// truncate to take it off again. Defined here, so no cipher crate's version decides its shape.
pub trait AeadBuffer: AsRef<[u8]> + AsMut<[u8]> {
    fn len_bytes(&self) -> usize {
        self.as_ref().len()
    }
    fn append(&mut self, other: &[u8]) -> Result<(), Error>;
    /// Like `Vec::truncate`: a length past the end leaves the buffer as it is.
    fn truncate_to(&mut self, len: usize);
}

impl<T: EzBuffer> AeadBuffer for T {
    fn append(&mut self, other: &[u8]) -> Result<(), Error> {
        EzBuffer::extend_from_slice(self, other)
    }

    fn truncate_to(&mut self, len: usize) {
        EzBuffer::truncate(self, len)
    }
}

/// The bytes of `inner` from `start` on, as a buffer of their own: what an AEAD seals when the
/// bytes before `start` are its associated data.
pub struct SuffixBuffer<'a> {
    inner: &'a mut dyn AeadBuffer,
    start: usize,
}

impl<'a> SuffixBuffer<'a> {
    /// `None` when `start` is past the end of `inner`.
    pub fn new(inner: &'a mut dyn AeadBuffer, start: usize) -> Option<Self> {
        (start <= inner.len_bytes()).then_some(Self { inner, start })
    }
}

impl AsRef<[u8]> for SuffixBuffer<'_> {
    fn as_ref(&self) -> &[u8] {
        &self.inner.as_ref()[self.start..]
    }
}

impl AsMut<[u8]> for SuffixBuffer<'_> {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.inner.as_mut()[self.start..]
    }
}

impl AeadBuffer for SuffixBuffer<'_> {
    fn append(&mut self, other: &[u8]) -> Result<(), Error> {
        self.inner.append(other)
    }

    fn truncate_to(&mut self, len: usize) {
        self.inner.truncate_to(self.start + len)
    }
}

pub struct InPlaceBuffer<'a, T> {
    inner: &'a mut T,
    window: Range<usize>,
}

impl<'a, T: EzBuffer> InPlaceBuffer<'a, T> {
    /// `window`: agnostic to the length. The window may be greater than the length, but MUST be less than the capacity
    pub fn new<'b: 'a>(inner: &'b mut T, window: Range<usize>) -> Option<InPlaceBuffer<'a, T>> {
        if window.end > inner.capacity() {
            None
        } else {
            Some(Self { inner, window })
        }
    }
}

impl<T: EzBuffer> AeadBuffer for InPlaceBuffer<'_, T> {
    fn len_bytes(&self) -> usize {
        self.inner.len()
    }

    fn append(&mut self, other: &[u8]) -> Result<(), Error> {
        let start = self.window.start;
        let new_end = self.window.end + other.len();
        self.window = start..new_end;
        self.inner.extend_from_slice(other)
    }

    /// Like `Vec::truncate`, a length past the end leaves the buffer as it is, so the window never
    /// reaches past the bytes it views.
    fn truncate_to(&mut self, len: usize) {
        let start = self.window.start;
        let end = len.min(self.inner.len()).max(start);
        self.window = start..end;
        self.inner.truncate(end);
    }
}

impl<T: EzBuffer> AsMut<[u8]> for InPlaceBuffer<'_, T> {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.inner.as_mut()[self.window.clone()]
    }
}

impl<T: EzBuffer> AsRef<[u8]> for InPlaceBuffer<'_, T> {
    fn as_ref(&self) -> &[u8] {
        &self.inner.as_ref()[self.window.clone()]
    }
}

#[allow(clippy::len_without_is_empty)]
pub trait EzBuffer: AsRef<[u8]> + AsMut<[u8]> + BufMut {
    fn len(&self) -> usize;
    fn extend_from_slice(&mut self, other: &[u8]) -> Result<(), Error>;
    fn truncate(&mut self, len: usize);
    fn capacity(&self) -> usize;
    fn split_off(&mut self, idx: usize) -> Self;
    fn unsplit(&mut self, other: Self);
    fn split_to(&mut self, idx: usize) -> Self;
    /// Makes room for at least `additional` more bytes.
    fn reserve(&mut self, additional: usize);

    fn subset(&self, range: Range<usize>) -> &[u8] {
        &self.as_ref()[range]
    }
    fn subset_mut(&mut self, range: Range<usize>) -> &mut [u8] {
        &mut self.as_mut()[range]
    }

    fn try_truncate(&mut self, len: usize) -> Result<(), Error> {
        if len > self.len() {
            Err(citadel_io::error!(
                citadel_io::ErrorCode::BufferTruncateOutOfRange,
                len,
                self.len()
            ))
        } else {
            self.truncate(len);
            Ok(())
        }
    }
}

impl EzBuffer for Vec<u8> {
    fn len(&self) -> usize {
        self.len()
    }

    fn extend_from_slice(&mut self, other: &[u8]) -> Result<(), Error> {
        self.extend_from_slice(other);
        Ok(())
    }

    fn truncate(&mut self, len: usize) {
        self.truncate(len)
    }

    fn capacity(&self) -> usize {
        self.capacity()
    }

    fn split_off(&mut self, idx: usize) -> Self {
        self.split_off(idx)
    }

    fn unsplit(&mut self, other: Self) {
        self.extend_from_slice(other.as_slice());
    }

    fn reserve(&mut self, additional: usize) {
        self.reserve(additional)
    }

    fn split_to(&mut self, idx: usize) -> Self {
        let mut tail = self.split_off(idx);
        // swap head into tail
        std::mem::swap(self, &mut tail);
        tail // now, is the head
    }
}

impl EzBuffer for BytesMut {
    fn len(&self) -> usize {
        self.len()
    }

    fn extend_from_slice(&mut self, other: &[u8]) -> Result<(), Error> {
        self.extend_from_slice(other);
        Ok(())
    }

    fn truncate(&mut self, len: usize) {
        self.truncate(len)
    }

    fn capacity(&self) -> usize {
        self.capacity()
    }

    fn split_off(&mut self, idx: usize) -> Self {
        self.split_off(idx)
    }

    fn unsplit(&mut self, other: Self) {
        self.unsplit(other);
    }

    fn split_to(&mut self, idx: usize) -> Self {
        self.split_to(idx)
    }

    fn reserve(&mut self, additional: usize) {
        self.reserve(additional)
    }
}
