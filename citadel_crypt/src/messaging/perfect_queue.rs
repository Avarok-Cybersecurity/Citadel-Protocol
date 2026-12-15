//! The queue a Perfect-mode messenger keeps its messages in while each waits for a rekey of its
//! own, and the window that bounds it.
//!
//! A Perfect-mode message leaves only with a fresh key, one rekey round trip per message, so an
//! application sending faster than that queued without limit (2.3 GB in a 300k-message run). The
//! queue now holds at most a window's worth of bytes: a send that finds it full waits until the
//! drainer has sent a message, or fails once the messenger has ended. When rekeys happen does not
//! change; only how far ahead of them a sender may get.
use super::MessengerLayerOrderedMessage;
use citadel_io::tokio::sync::{Mutex, MutexGuard, Notify};
use std::collections::VecDeque;

/// How much a Perfect-mode messenger may hold queued behind pending rekeys before a send waits.
pub struct QueueWindow<P> {
    /// The bytes queued messages may weigh together. Admitted below it, one message may take the
    /// total past it, so a message larger than the window still leaves, alone.
    pub bytes: usize,
    /// The bytes a message carries. Its queue entry's own size is added to it, so a queue of empty
    /// messages is bounded too.
    pub weight: fn(&P) -> usize,
}

impl<P> Clone for QueueWindow<P> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<P> Copy for QueueWindow<P> {}

impl<P> QueueWindow<P> {
    fn charge(&self, message: &MessengerLayerOrderedMessage<P>) -> usize {
        (self.weight)(&message.message) + size_of::<MessengerLayerOrderedMessage<P>>()
    }
}

/// The queued messages, oldest first, and what they weigh together.
pub(super) struct Entries<P> {
    messages: VecDeque<MessengerLayerOrderedMessage<P>>,
    bytes: usize,
    window: QueueWindow<P>,
    closed: bool,
}

impl<P> Entries<P> {
    pub(super) fn len(&self) -> usize {
        self.messages.len()
    }

    pub(super) fn push_back(&mut self, message: MessengerLayerOrderedMessage<P>) {
        self.bytes += self.window.charge(&message);
        self.messages.push_back(message);
    }

    /// Puts back a message the drainer took and could not send: it keeps its place.
    pub(super) fn push_front(&mut self, message: MessengerLayerOrderedMessage<P>) {
        self.bytes += self.window.charge(&message);
        self.messages.push_front(message);
    }

    pub(super) fn pop_front(&mut self) -> Option<MessengerLayerOrderedMessage<P>> {
        let message = self.messages.pop_front()?;
        self.bytes = self.bytes.saturating_sub(self.window.charge(&message));
        Some(message)
    }

    /// Takes every queued message and refuses all later sends: the messenger has ended.
    pub(super) fn close(&mut self) -> VecDeque<MessengerLayerOrderedMessage<P>> {
        self.closed = true;
        self.bytes = 0;
        std::mem::take(&mut self.messages)
    }
}

pub(super) struct PerfectQueue<P> {
    pub(super) entries: Mutex<Entries<P>>,
    room: Notify,
}

/// The messenger has ended; nothing queued now would ever leave.
pub(super) struct Ended;

impl<P> PerfectQueue<P> {
    pub(super) fn new(window: QueueWindow<P>) -> Self {
        Self {
            entries: Mutex::new(Entries {
                messages: VecDeque::new(),
                bytes: 0,
                window,
                closed: false,
            }),
            room: Notify::new(),
        }
    }

    /// The queue, once it is below its window. Waits for the drainer to send a message while it is
    /// full; cancelling the wait reserves and loses nothing.
    pub(super) async fn lock_with_room(&self) -> Result<MutexGuard<'_, Entries<P>>, Ended> {
        loop {
            // Registered before the check, so a release between the check and the wait is seen.
            let released = self.room.notified();
            futures::pin_mut!(released);
            let _ = released.as_mut().enable();
            let entries = self.entries.lock().await;
            if entries.closed {
                return Err(Ended);
            }
            if entries.bytes < entries.window.bytes {
                return Ok(entries);
            }
            drop(entries);
            released.await;
        }
    }

    /// A message has left the queue for good (sent), or the queue has closed: wake a waiting send.
    pub(super) fn released(&self) {
        self.room.notify_waiters();
    }
}
