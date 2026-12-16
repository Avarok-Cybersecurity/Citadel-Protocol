//! Test-only: runs on the sealing thread after a packet's anti-replay number is drawn and before
//! the packet is queued, so a test can hold one sender there while others send
//! (`seal_order_tests`).
#![cfg(test)]

use std::cell::RefCell;

thread_local! {
    static AFTER_SEAL: RefCell<Option<Box<dyn FnMut()>>> = const { RefCell::new(None) };
}

/// Runs `hook` after every seal this thread performs, until [`disarm`].
pub(crate) fn arm(hook: impl FnMut() + 'static) {
    AFTER_SEAL.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

pub(crate) fn disarm() {
    AFTER_SEAL.with(|slot| *slot.borrow_mut() = None);
}

/// Called by the sealing path between the draw and the enqueue.
pub(crate) fn after_seal() {
    AFTER_SEAL.with(|slot| {
        if let Some(hook) = slot.borrow_mut().as_mut() {
            hook();
        }
    });
}
