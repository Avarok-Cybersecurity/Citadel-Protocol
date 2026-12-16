//! Locked allocations kept for reuse by small [`super::SecBuffer`]s.
//!
//! Locking a fresh allocation costs a global lock and, for its first holder of a page, an
//! `mlock` call; unlocking costs both again. A small buffer is made and dropped per packet, so
//! each thread keeps a few of its small allocations instead of freeing them: wiped, still
//! locked, and never handed to the allocator while kept, so the lock cannot lapse under them. A
//! kept allocation is taken again without the global lock or a system call.

use bytes::BytesMut;
use std::cell::RefCell;

/// The capacities a kept allocation has. A buffer longer than the last is never kept.
pub(super) const CLASSES: [usize; 6] = [64, 256, 1024, 4096, 16 * 1024, 64 * 1024];
/// How many idle allocations of each class one thread keeps: fewer of the large ones, for at most
/// 278 KiB per thread.
pub(super) const IDLE_PER_CLASS: [usize; CLASSES.len()] = [16, 16, 16, 16, 4, 2];

/// A thread's idle allocations by class: each wiped, empty and locked.
struct Idle([Vec<BytesMut>; CLASSES.len()]);

impl Drop for Idle {
    fn drop(&mut self) {
        for kept in self.0.iter_mut().flat_map(|class| class.drain(..)) {
            crate::utils::mem::unlock(kept.as_ptr(), kept.capacity());
        }
    }
}

thread_local! {
    static IDLE: RefCell<Idle> = RefCell::new(Idle(Default::default()));
}

/// An empty allocation of the smallest class that holds `len` bytes, and whether it is new (and
/// so not yet locked); `None` if `len` exceeds every class.
pub(super) fn take(len: usize) -> Option<(BytesMut, bool)> {
    let class = CLASSES.iter().position(|capacity| len <= *capacity)?;
    // A thread past its thread-local destructor has no idle allocations; it gets a new one.
    let kept = IDLE
        .try_with(|idle| idle.borrow_mut().0[class].pop())
        .ok()
        .flatten();
    Some(match kept {
        Some(kept) => (kept, false),
        None => (BytesMut::with_capacity(CLASSES[class]), true),
    })
}

/// Keeps `buffer`, which must be wiped and locked, for reuse on this thread. It comes back when
/// it is not a kept class's size or the thread keeps enough of its class already: the caller
/// unlocks and frees it then.
pub(super) fn give_back(mut buffer: BytesMut) -> Result<(), BytesMut> {
    let Some(class) = CLASSES.iter().position(|c| *c == buffer.capacity()) else {
        return Err(buffer);
    };
    buffer.clear();
    let mut buffer = Some(buffer);
    let _ = IDLE.try_with(|idle| {
        let mut idle = idle.borrow_mut();
        if idle.0[class].len() < IDLE_PER_CLASS[class] {
            idle.0[class].extend(buffer.take());
        }
    });
    buffer.map_or(Ok(()), Err)
}

/// How many allocations this thread keeps idle (tests only).
#[cfg(test)]
pub(super) fn idle_count() -> usize {
    IDLE.with(|idle| idle.borrow().0.iter().map(Vec::len).sum())
}
