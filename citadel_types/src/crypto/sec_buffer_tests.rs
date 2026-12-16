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
        drop(SecBuffer::from(
            &vec![1u8; CLASSES[CLASSES.len() - 1] + 1][..],
        ));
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

/// A wipe covers the furthest the length has reached in the allocation, not the length now: a
/// kept allocation, read whole when idle again, holds nothing any buffer wrote into it.
#[cfg(not(target_family = "wasm"))]
#[test]
fn a_kept_allocation_holds_nothing_any_buffer_wrote_into_it() {
    use super::super::sec_buffer_pool::CLASSES;
    std::thread::spawn(|| {
        let class = CLASSES[3];
        let first = SecBuffer::from(&vec![0x55u8; class][..]);
        let ptr = first.inner.as_ptr() as usize;
        drop(first);
        let mut second = SecBuffer::from(&[0xAAu8; 1150][..]);
        assert_eq!(second.inner.as_ptr() as usize, ptr, "reused");
        second.handle().extend_from_slice(&[0xBBu8; 1850]);
        assert_eq!(second.inner.as_ptr() as usize, ptr, "grown in place");
        second.handle().truncate(10);
        drop(second);
        // SAFETY: the allocation is kept alive, idle, by this thread's pool.
        let kept = unsafe { std::slice::from_raw_parts(ptr as *const u8, class) };
        let left = kept.iter().position(|byte| *byte != 0);
        assert_eq!(left, None, "a written byte survived the wipe");
    })
    .join()
    .unwrap();
}

/// An adopted allocation's spare capacity may hold what its last owner truncated away; the wipe
/// covers all of it.
#[test]
fn an_adopted_allocation_is_wiped_through_its_spare_capacity() {
    let mut adopted = BytesMut::with_capacity(64);
    adopted.extend_from_slice(&[0xCCu8; 64]);
    adopted.truncate(8);
    let mut b = SecBuffer::from(adopted);
    b.wipe();
    // SAFETY: the allocation holds 64 initialised bytes (written above); truncating changed only
    // the length, so reading them through the base pointer stays in bounds.
    let held = unsafe { std::slice::from_raw_parts(b.inner.as_ptr(), 64) };
    assert!(held.iter().all(|byte| *byte == 0), "{held:?}");
}

/// Messages of 16 and 64 KiB are made and dropped per packet too: their allocations are kept, a
/// few per thread, so they skip the global page-lock registry and `mlock` as small ones do.
#[cfg(not(target_family = "wasm"))]
#[test]
fn large_message_allocations_are_kept_a_few_per_thread() {
    use super::super::sec_buffer_pool::{idle_count, CLASSES, IDLE_PER_CLASS};
    std::thread::spawn(|| {
        let largest = CLASSES.len() - 1;
        let first = SecBuffer::from(&vec![7u8; 16 * 1024][..]);
        let ptr = first.inner.as_ptr() as usize;
        drop(first);
        assert_eq!(idle_count(), 1, "a 16 KiB allocation is kept");
        let second = SecBuffer::from(&vec![8u8; 9000][..]);
        assert_eq!(second.inner.as_ptr() as usize, ptr, "and reused");
        drop(second);
        let many: Vec<_> = (0..IDLE_PER_CLASS[largest] + 1)
            .map(|_| SecBuffer::from(&vec![9u8; CLASSES[largest]][..]))
            .collect();
        drop(many);
        assert_eq!(
            idle_count(),
            1 + IDLE_PER_CLASS[largest],
            "no more than the cap"
        );
    })
    .join()
    .unwrap();
}
