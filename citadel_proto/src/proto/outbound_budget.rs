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

pub(crate) struct OutboundBudget {
    limit: usize,
    /// At or below this many bytes queued, [`Self::room`] lets a waiting sender go on.
    window: usize,
    /// Signalled when the bytes queued fall to the window, and when the stream ends.
    room: Notify,
    queued: AtomicUsize,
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
            exhausted: AtomicBool::new(false),
            total,
        }
    }

    /// Whether `len` more bytes may be queued. Once one send is refused, every later one is.
    pub(crate) fn admit(self: &Arc<Self>, len: usize) -> bool {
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
        if let Some(total) = &self.total {
            total.release(held);
        }
        self.room.notify_waiters();
    }

    /// Waits until the bytes queued are within the stream's flow window. False once the stream
    /// is over: nothing queued now would leave, and the caller must report its send as failed.
    pub(crate) async fn room(&self) -> bool {
        loop {
            let notified = self.room.notified();
            let mut notified = std::pin::pin!(notified);
            // Registered before the check, so a release between the check and the wait is seen.
            notified.as_mut().enable();
            if self.is_exhausted() {
                return false;
            }
            if self.queued() <= self.window {
                return true;
            }
            notified.await;
        }
    }

    /// `len` bytes were taken by the writer, or will never be sent. What [`Self::end`] already
    /// returned is not returned twice.
    pub(crate) fn release(&self, len: usize) {
        let mut queued = self.queued.load(Ordering::Acquire);
        let taken = loop {
            let taken = queued.min(len);
            match self.queued.compare_exchange_weak(
                queued,
                queued - taken,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break taken,
                Err(now) => queued = now,
            }
        };
        if let Some(total) = &self.total {
            total.release(taken);
        }
        // Only the release that brings the queue down to the window wakes the waiters, so the
        // writer's path pays one comparison per packet.
        if queued > self.window && queued - taken <= self.window {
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
