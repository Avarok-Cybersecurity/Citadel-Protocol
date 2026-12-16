//! [`SecureBufMutHandle`]: changing a [`SecBuffer`]'s contents without reallocating it unseen.
use super::SecBuffer;
use bytes::BufMut;
use std::ops::{Deref, DerefMut};

/// Mutable access to a [`SecBuffer`]. It can change bytes and the length, and it grows the
/// buffer only through [`SecBuffer::reserve`].
pub struct SecureBufMutHandle<'a> {
    pub(super) inner: &'a mut SecBuffer,
}

impl SecureBufMutHandle<'_> {
    pub fn extend_from_slice(&mut self, extend: &[u8]) {
        self.inner.reserve(extend.len());
        self.inner.inner.extend_from_slice(extend);
        self.inner.note_written();
    }

    pub fn put_bytes(&mut self, val: u8, count: usize) {
        self.inner.reserve(count);
        self.inner.inner.put_bytes(val, count);
        self.inner.note_written();
    }

    /// Shortens the buffer. The bytes past the new length stay in the allocation until the
    /// buffer drops, which wipes them.
    pub fn truncate(&mut self, len: usize) {
        self.inner.inner.truncate(len);
    }

    pub fn clear(&mut self) {
        self.truncate(0);
    }
}

impl Deref for SecureBufMutHandle<'_> {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.inner.inner[..]
    }
}

impl DerefMut for SecureBufMutHandle<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner.inner[..]
    }
}
