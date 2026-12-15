//! How many bytes may wait in a peer-facing stream's outbound queue.
//!
//! A stream's queue grows only as fast as its peer reads, so a peer that stops reading would
//! otherwise grow it without bound. Each peer-facing stream (a session's primary stream, and a
//! direct P2P stream) carries an [`OutboundBudget`]: once the bytes queued and not yet taken by
//! the writer would exceed it, the stream is over. Every later send fails, and the writer's
//! receiver ends, which ends the stream and the session it carries.
//!
//! A server's streams also count against one node-wide total (see
//! [`OutboundTotal`](crate::proto::outbound_total::OutboundTotal)): a send that would take the
//! node past it ends the stream holding the most, so all the streams together hold at most that
//! much, and a stream whose peer reads is not ended for one whose peer does not.
//!
//! The budget is the last resort, not flow control. A stream also has a flow window, far below it:
//! a session's message sender waits for [`OutboundBudget::room`] before it queues a user message,
//! so an application that sends faster than its peer reads is made to wait, and only traffic that
//! is not paced that way can reach the budget.
//!
//! Each packet has a [`Class`]. File payload is [`Class::Bulk`]: the writer takes it only when no
//! other packet waits, and the flow window does not count it, since group acknowledgements pace it.
//! Everything else (messages, acknowledgements, control) is [`Class::Control`].

use crate::proto::outbound_total::{charge_within, OutboundTotal};
use citadel_io::tokio::sync::Notify;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

/// The most bytes a peer-facing stream holds queued for its writer. Packets reach the queue
/// paced by what the peer acknowledges: a file transfer keeps about one and a half
/// 10 MiB groups unacknowledged, so this admits more than a dozen concurrent transfers to one
/// slow peer, while bounding what a peer that has stopped reading can make this node hold.
pub(crate) const MAX_QUEUED_OUTBOUND_BYTES: usize = 256 * 1024 * 1024;

/// How many bytes a stream may hold queued before a user message waits to join them. A few
/// bandwidth-delay products of a fast link (1 Gbit/s at 50 ms is about 6 MiB), so a sender that
/// waits here still keeps the link busy.
pub(crate) const STREAM_FLOW_WINDOW_BYTES: usize = 8 * 1024 * 1024;

/// Which of a stream's two queues a packet waits in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Class {
    /// Messages, acknowledgements and control: taken first, and counted by the flow window.
    Control,
    /// File payload: taken only when no control packet waits.
    Bulk,
}

pub(crate) struct OutboundBudget {
    limit: usize,
    /// At or below this many control bytes queued, [`Self::room`] lets a waiting sender go on.
    window: usize,
    /// Signalled when the control bytes queued fall to the window, and when the stream ends.
    room: Notify,
    /// Every byte queued, of both classes: what the limit bounds.
    queued: AtomicUsize,
    /// The [`Class::Control`] bytes among them: what the flow window bounds.
    control: AtomicUsize,
    exhausted: AtomicBool,
    /// The node-wide total this stream's bytes also count against, on a server.
    total: Option<Arc<OutboundTotal>>,
}

impl OutboundBudget {
    pub(crate) fn new(limit: usize, window: usize) -> Arc<Self> {
        Arc::new(Self::unenrolled(limit, window, None))
    }

    /// A stream's budget of `limit` bytes, whose bytes also count against `total`.
    pub(crate) fn within(limit: usize, window: usize, total: Arc<OutboundTotal>) -> Arc<Self> {
        let budget = Arc::new(Self::unenrolled(limit, window, Some(total.clone())));
        total.enrol(&budget);
        budget
    }

    fn unenrolled(limit: usize, window: usize, total: Option<Arc<OutboundTotal>>) -> Self {
        Self {
            limit,
            window: window.min(limit),
            room: Notify::new(),
            queued: AtomicUsize::new(0),
            control: AtomicUsize::new(0),
            exhausted: AtomicBool::new(false),
            total,
        }
    }

    /// Whether `len` more bytes of `class` may be queued. Once one send is refused, every later one
    /// is.
    pub(crate) fn admit(self: &Arc<Self>, len: usize, class: Class) -> bool {
        let admitted = self.admit_bytes(len);
        if admitted && class == Class::Control {
            let _ = self.control.fetch_add(len, Ordering::AcqRel);
        }
        admitted
    }

    fn admit_bytes(self: &Arc<Self>, len: usize) -> bool {
        if self.is_exhausted() {
            return false;
        }
        if !charge_within(&self.queued, len, self.limit) {
            self.end("this stream's", self.limit);
            return false;
        }
        let Some(total) = &self.total else {
            return true;
        };
        // Each pass ends one other stream, so this ends at the latest when this stream holds the
        // most (`heaviest` never passes over it for one that holds no more).
        while !total.charge(len) {
            let heaviest = total.heaviest(self);
            if Arc::ptr_eq(&heaviest, self) {
                let _ = self.queued.fetch_sub(len, Ordering::AcqRel);
                self.end("the node's", total.limit());
                return false;
            }
            heaviest.end("the node's", total.limit());
        }
        true
    }

    /// Ends this stream: no later send is admitted, its writer's receiver ends, and what it holds
    /// no longer counts against the node's total.
    fn end(&self, whose: &str, limit: usize) {
        if self.exhausted.swap(true, Ordering::AcqRel) {
            return;
        }
        log::warn!(target: "citadel", "Outbound queue would exceed {whose} {limit} bytes; ending the stream holding the most, whose peer is not reading.");
        let held = self.queued.swap(0, Ordering::AcqRel);
        let _ = self.control.swap(0, Ordering::AcqRel);
        if let Some(total) = &self.total {
            total.release(held);
        }
        self.room.notify_waiters();
    }

    /// Waits until the control bytes queued are within the stream's flow window. False once the
    /// stream is over: nothing queued now would leave, and the caller must report its send as
    /// failed.
    pub(crate) async fn room(&self) -> bool {
        loop {
            let notified = self.room.notified();
            let mut notified = std::pin::pin!(notified);
            // Registered before the check, so a release between the check and the wait is seen.
            notified.as_mut().enable();
            if self.is_exhausted() {
                return false;
            }
            if self.control.load(Ordering::Acquire) <= self.window {
                return true;
            }
            notified.await;
        }
    }

    /// `len` bytes of `class` were taken by the writer, or will never be sent. What
    /// [`Self::end`] already returned is not returned twice.
    pub(crate) fn release(&self, len: usize, class: Class) {
        let (_, taken) = take_up_to(&self.queued, len);
        if let Some(total) = &self.total {
            total.release(taken);
        }
        if class == Class::Bulk {
            return;
        }
        // Only the release that brings the control bytes down to the window wakes the waiters,
        // so the writer's path pays one comparison per packet.
        let (before, taken) = take_up_to(&self.control, len);
        if before > self.window && before - taken <= self.window {
            self.room.notify_waiters();
        }
    }

    pub(crate) fn is_exhausted(&self) -> bool {
        self.exhausted.load(Ordering::Acquire)
    }

    pub(crate) fn queued(&self) -> usize {
        self.queued.load(Ordering::Acquire)
    }
}

/// Takes up to `len` from `counter`, never below zero: (what it held, what was taken).
pub(crate) fn take_up_to(counter: &AtomicUsize, len: usize) -> (usize, usize) {
    let mut held = counter.load(Ordering::Acquire);
    loop {
        let taken = held.min(len);
        match counter.compare_exchange_weak(held, held - taken, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => return (held, taken),
            Err(now) => held = now,
        }
    }
}
