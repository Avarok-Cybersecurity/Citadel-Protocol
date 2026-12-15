//! Flow control for a connection's outbound messages, from the application's send to its stream.
//!
//! A connection's ratchet manager hands every message (a user message, alone or riding a rekey,
//! and the rekey's own messages) to a [`CreditedSender`]. Each one is charged its weight in bytes
//! against the connection's [`SendCredit`]; once the bytes charged and not yet queued on the stream
//! reach the credit's window, the next send waits. The session's message sender returns a
//! message's weight once it has put it on the stream, which it does only when the stream's queue
//! is within its flow window (`OutboundBudget::room`). So a fast application waits on its peer,
//! and what it has sent and not yet seen leave is bounded by the two windows together.
//!
//! When the connection's feed ends, the credit is closed: a waiting send, and every later one,
//! fails with an error the application sees, instead of being held or dropped unseen.

use crate::error::NetworkError;
use crate::proto::session::UserMessage;
use citadel_crypt::messaging::{MessengerLayerOrderedMessage, QueueWindow};
use citadel_crypt::ratchets::ratchet_manager::RatchetMessage;
use citadel_io::tokio::sync::mpsc::UnboundedSender;
use futures::task::{AtomicWaker, Context, Poll};
use futures::Sink;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

pub(crate) type RatchetOut = RatchetMessage<MessengerLayerOrderedMessage<UserMessage>>;

/// How many bytes of a connection's messages a send may have handed over that its message sender
/// has not yet put on the stream.
pub(crate) const SEND_CREDIT_BYTES: usize = 4 * 1024 * 1024;

pub(crate) struct SendCredit {
    window: usize,
    charged: AtomicUsize,
    closed: AtomicBool,
    /// The one sender waiting for credit: the ratchet manager polls its sink under a lock.
    waiting: AtomicWaker,
}

impl SendCredit {
    pub(crate) fn new(window: usize) -> Arc<Self> {
        Arc::new(Self {
            window,
            charged: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
            waiting: AtomicWaker::new(),
        })
    }

    fn poll_room(&self, cx: &mut Context<'_>) -> Poll<Result<(), NetworkError>> {
        // Registered before the check, so a release between the check and Pending is seen.
        self.waiting.register(cx.waker());
        if self.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(Self::ended()));
        }
        if self.charged.load(Ordering::Acquire) < self.window {
            return Poll::Ready(Ok(()));
        }
        Poll::Pending
    }

    /// Admitted below the window, one message may take the charge past it: a message larger
    /// than the window still leaves, alone.
    fn charge(&self, weight: usize) {
        let _ = self.charged.fetch_add(weight, Ordering::AcqRel);
    }

    /// `weight` bytes charged for one message have reached the stream, or will never leave.
    pub(crate) fn release(&self, weight: usize) {
        let _ = crate::proto::outbound_budget::take_up_to(&self.charged, weight);
        self.waiting.wake();
    }

    /// The feed has ended: a waiting send and every later one fail.
    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.waiting.wake();
    }

    fn ended() -> NetworkError {
        NetworkError::internal("The connection's outbound feed has ended")
    }
}

/// The bytes a user message weighs, against the send credit and in a Perfect-mode queue alike.
fn user_weight(message: &UserMessage) -> usize {
    message.packet.len()
}

/// A Perfect-mode messenger's queue holds at most what the send credit lets a BestEffort sender
/// get ahead by: a send that finds it full waits for the queue's drainer.
pub(crate) fn perfect_queue_window() -> QueueWindow<UserMessage> {
    QueueWindow {
        bytes: SEND_CREDIT_BYTES,
        weight: user_weight,
    }
}

/// The bytes `message` charges against its connection's credit: what it carries.
pub(crate) fn weight(message: &RatchetOut) -> usize {
    let user = |attached: &Option<MessengerLayerOrderedMessage<UserMessage>>| {
        attached.as_ref().map_or(0, |m| user_weight(&m.message))
    };
    match message {
        RatchetMessage::JustMessage(m) => user_weight(&m.message),
        RatchetMessage::AliceToBob {
            payload,
            attached_payload,
            ..
        } => payload.len() + user(attached_payload),
        RatchetMessage::BobToAlice(payload, ..) => payload.len(),
        RatchetMessage::EpochAliceToBob { payload, .. } => payload.len(),
        _ => 0,
    }
}

/// The sink a connection's ratchet manager sends through: it waits for credit before each
/// message, and charges the message's [`weight`].
pub(crate) struct CreditedSender {
    tx: UnboundedSender<RatchetOut>,
    credit: Arc<SendCredit>,
}

impl CreditedSender {
    pub(crate) fn new(tx: UnboundedSender<RatchetOut>, credit: Arc<SendCredit>) -> Self {
        Self { tx, credit }
    }
}

impl Sink<RatchetOut> for CreditedSender {
    type Error = NetworkError;

    fn poll_ready(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        if self.tx.is_closed() {
            return Poll::Ready(Err(SendCredit::ended()));
        }
        self.credit.poll_room(cx)
    }

    fn start_send(self: Pin<&mut Self>, item: RatchetOut) -> Result<(), Self::Error> {
        let weight = weight(&item);
        self.credit.charge(weight);
        self.tx.send(item).map_err(|_| {
            self.credit.release(weight);
            SendCredit::ended()
        })
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
}
