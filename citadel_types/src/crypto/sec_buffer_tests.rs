use super::*;

/// Bytes a buffer once held stay in its allocation after it shrinks; the wipe must reach them.
#[test]
fn a_wipe_reaches_bytes_beyond_the_current_length() {
    let mut b = SecBuffer::from(&[0xAAu8; 32][..]);
    b.handle().truncate(0);
    b.wipe();
    // SAFETY: the allocation holds at least 32 initialised bytes (written above); truncating
    // changed only the length, so reading them through the base pointer stays in bounds.
    let held = unsafe { std::slice::from_raw_parts(b.inner.as_ptr(), 32) };
    assert!(held.iter().all(|byte| *byte == 0), "{held:?}");
}

#[cfg(not(target_family = "wasm"))]
#[test]
fn the_lock_covers_the_whole_allocation() {
    let page = 64 * 1024;
    let mut b = SecBuffer::with_capacity(3 * page);
    b.handle().put_bytes(7, 1);
    let tail = b.inner.as_ptr() as usize + 2 * page;
    assert!(
        utils::mem::holders_of_page(tail) > 0,
        "the spare capacity is locked"
    );
}

#[test]
fn growth_through_the_handle_keeps_the_contents() {
    let mut b = SecBuffer::with_capacity(4);
    {
        let mut h = b.handle();
        h.extend_from_slice(b"secret");
        h.put_bytes(b'!', 3);
        h[0] = b'S';
    }
    assert_eq!(b.as_ref(), b"Secret!!!");
    b.handle().clear();
    assert!(b.is_empty());
}

/// A small buffer's allocation is kept by its thread when it drops, wiped and still locked, and
/// the next small buffer of its class reuses it.
#[cfg(not(target_family = "wasm"))]
#[test]
fn a_dropped_small_buffer_is_kept_wiped_and_locked_for_the_next() {
    use super::super::sec_buffer_pool::{idle_count, CLASSES};
    // A fresh thread, so no other test's buffers are idle in it.
    std::thread::spawn(|| {
        let first = SecBuffer::from(&[0xC3u8; 40][..]);
        let ptr = first.inner.as_ptr() as usize;
        assert_eq!(first.inner.capacity(), CLASSES[0]);
        drop(first);
        assert_eq!(idle_count(), 1);
        // SAFETY: the allocation is kept alive, idle, by this thread's pool.
        let kept = unsafe { std::slice::from_raw_parts(ptr as *const u8, CLASSES[0]) };
        assert!(kept.iter().all(|byte| *byte == 0), "wiped while idle");
        assert!(utils::mem::holders_of_page(ptr) > 0, "locked while idle");

        let second = SecBuffer::from("again");
        assert_eq!(second.inner.as_ptr() as usize, ptr, "reused");
        assert_eq!(second.as_ref(), b"again");
        assert_eq!(idle_count(), 0);
        let grown = second.clone();
        drop(second);
        drop(grown);
        assert_eq!(idle_count(), 2);
    })
    .join()
    .unwrap();
}

/// A buffer past the largest class, or one that grew out of its kept allocation, is not kept.
#[test]
fn only_small_unchanged_allocations_are_kept() {
    std::thread::spawn(|| {
        use super::super::sec_buffer_pool::{idle_count, CLASSES};
        drop(SecBuffer::from(&vec![1u8; CLASSES[3] + 1][..]));
        assert_eq!(idle_count(), 0);
        let mut grown = SecBuffer::from(&[2u8; 10][..]);
        grown.handle().extend_from_slice(&[3u8; 100]);
        assert_eq!(grown.as_ref().len(), 110);
        drop(grown);
        assert_eq!(idle_count(), 0);
    })
    .join()
    .unwrap();
}
