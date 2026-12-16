//! The outbound queue of one stream: a session's primary stream, a direct P2P stream, or a
//! node-local relay. A peer-facing stream's queue carries an [`OutboundBudget`], and is two
//! queues: file payload waits in its own, which the writer takes from only when nothing else
//! waits, so a message or an acknowledgement never queues behind a file (see [`Class`]).

use crate::error::NetworkError;
use crate::proto::outbound_budget::{Class, OutboundBudget, STREAM_FLOW_WINDOW_BYTES};
use crate::proto::outbound_sender::{
    unbounded, OutboundPacket, SendError, UnboundedReceiver, UnboundedSender,
};
use crate::proto::outbound_total::OutboundTotal;
use crate::proto::sealable::Sealable;
use bytes::{Bytes, BytesMut};
use citadel_io::tokio_stream::wrappers::UnboundedReceiverStream;
use futures::task::{Context, Poll};
use std::pin::Pin;
use std::sync::Arc;

/// A stream's outbound queue: with a budget (see [`OutboundBudget`]) and a queue for file
/// payload for a peer-facing stream, with neither for a node-local queue, whose one queue takes
/// both classes.
#[derive(Clone)]
pub struct OutboundPrimaryStreamSender {
    control: UnboundedSender<OutboundPacket>,
    bulk: Option<UnboundedSender<OutboundPacket>>,
    budget: Option<Arc<OutboundBudget>>,
    /// Held while a packet is sealed and queued, so packets are queued in the order their
    /// anti-replay numbers were drawn (see [`Sealable`]).
    order: Arc<citadel_io::Mutex<()>>,
}

impl OutboundPrimaryStreamSender {
    /// True once the stream's writer is gone: nothing sent now would leave.
    #[inline]
    pub fn is_closed(&self) -> bool {
        self.control.0.is_closed()
    }

    /// Seals `packet` and queues it in one critical section: no packet sealed after it can be
    /// queued before it (see [`Sealable`]). A packet already sealed is queued as it is.
    pub(crate) fn send_sealable(&self, packet: Sealable) -> Result<(), NetworkError> {
        let closed = |_| citadel_io::error!(citadel_io::ErrorCode::SessionPrimaryStreamClosed);
        if !packet.draws_a_number() {
            return self.unbounded_send(packet.seal()?).map_err(closed);
        }
        let _order = self.order.lock();
        let packet = packet.seal()?;
        #[cfg(test)]
        crate::proto::seal_order_hook::after_seal();
        self.unbounded_send(packet).map_err(closed)
    }

    /// Queues a packet sealed elsewhere: one this node relays, or one sealed under no key. A
    /// packet this node seals goes through [`Self::send_sealable`].
    #[inline]
    pub fn unbounded_send(&self, item: bytes::BytesMut) -> Result<(), SendError<OutboundPacket>> {
        self.send(OutboundPacket::Contiguous(item), Class::Control)
    }

    /// Queues a file payload packet this node relays: it waits behind every other packet.
    #[inline]
    pub(crate) fn relay_file_payload(
        &self,
        packet: BytesMut,
    ) -> Result<(), SendError<OutboundPacket>> {
        self.send(OutboundPacket::Contiguous(packet), Class::Bulk)
    }

    /// Runs `settle`, then queues `packet`, which announces what `settle` did: whoever receives it
    /// may act on it at once, from another thread. Not run for a stream whose writer is gone.
    pub(crate) fn send_once_settled<T>(
        &self,
        packet: Sealable,
        settle: impl FnOnce() -> T,
    ) -> Result<T, NetworkError> {
        if self.is_closed() {
            return Err(citadel_io::error!(
                citadel_io::ErrorCode::SessionPrimaryStreamClosed
            ));
        }
        let settled = settle();
        self.send_sealable(packet)?;
        Ok(settled)
    }

    /// Queues a file payload packet, whose header and payload are sent as two buffers via vectored
    /// I/O, eliminating the copy that materializing a single contiguous packet would require. It
    /// waits behind every other packet.
    #[inline]
    pub fn send_file_payload(
        &self,
        header: BytesMut,
        payload: Bytes,
    ) -> Result<(), SendError<OutboundPacket>> {
        self.send(OutboundPacket::Split { header, payload }, Class::Bulk)
    }

    /// Queue a flush-barrier: the writer flushes everything queued before this marker, then signals
    /// `ack`. See [`OutboundPacket::Flush`].
    #[inline]
    fn send_flush(
        &self,
        ack: citadel_io::tokio::sync::oneshot::Sender<()>,
    ) -> Result<(), SendError<OutboundPacket>> {
        self.send(OutboundPacket::Flush(ack), Class::Control)
    }

    /// Queue `packet`, then wait until the writer has flushed it to the socket. A session that
    /// ends once it has replied awaits this before it reads as ending: from then on its tasks
    /// may stop and drop the writer with the reply still queued. Resolves early when the writer
    /// is gone, since nothing queued would leave then.
    pub(crate) async fn send_and_flush(&self, packet: Sealable) -> Result<(), NetworkError> {
        let (ack_tx, ack_rx) = citadel_io::tokio::sync::oneshot::channel();
        self.send_sealable(packet)?;
        self.send_flush(ack_tx)
            .map_err(|_| citadel_io::error!(citadel_io::ErrorCode::SessionPrimaryStreamClosed))?;
        // Err: the writer dropped the barrier unflushed, so its stream has ended.
        let _ = ack_rx.await;
        Ok(())
    }

    /// Waits until the writer has flushed everything queued before this call. False when the
    /// writer is gone, which leaves what was queued unsent.
    pub async fn flushed(&self) -> bool {
        let (ack_tx, ack_rx) = citadel_io::tokio::sync::oneshot::channel();
        self.send_flush(ack_tx).is_ok() && ack_rx.await.is_ok()
    }

    fn send(&self, packet: OutboundPacket, class: Class) -> Result<(), SendError<OutboundPacket>> {
        let len = packet.body_len();
        if let Some(budget) = &self.budget {
            if !budget.admit(len, class) {
                return Err(SendError(packet));
            }
        }
        let queue = match (class, &self.bulk) {
            (Class::Bulk, Some(bulk)) => bulk,
            _ => &self.control,
        };
        queue.unbounded_send(packet).inspect_err(|_| {
            // The writer is gone: these bytes will never be taken.
            if let Some(budget) = &self.budget {
                budget.release(len, class);
            }
        })
    }

    /// Waits until the stream's queue is within its flow window (see
    /// [`OutboundBudget::room`]). A node-local queue has no window and never waits. False once
    /// the stream is over.
    pub(crate) async fn room(&self) -> bool {
        match &self.budget {
            Some(budget) => budget.room().await,
            None => true,
        }
    }

    #[cfg(test)]
    pub(crate) fn budget(&self) -> Option<&OutboundBudget> {
        self.budget.as_deref()
    }
}

impl From<UnboundedSender<OutboundPacket>> for OutboundPrimaryStreamSender {
    fn from(inner: UnboundedSender<OutboundPacket>) -> Self {
        Self {
            control: inner,
            bulk: None,
            budget: None,
            order: Arc::default(),
        }
    }
}

/// The channel of a peer-facing stream, whose queue holds at most `limit` bytes, and whose bytes
/// also count against the node's `total`, when it has one. Its flow window is
/// [`STREAM_FLOW_WINDOW_BYTES`].
pub(crate) fn budgeted_primary_channel(
    limit: usize,
    total: Option<Arc<OutboundTotal>>,
) -> (OutboundPrimaryStreamSender, OutboundPrimaryStreamReceiver) {
    windowed_primary_channel(limit, STREAM_FLOW_WINDOW_BYTES, total)
}

/// [`budgeted_primary_channel`] with a flow window of `window` bytes.
pub(crate) fn windowed_primary_channel(
    limit: usize,
    window: usize,
    total: Option<Arc<OutboundTotal>>,
) -> (OutboundPrimaryStreamSender, OutboundPrimaryStreamReceiver) {
    let (control, control_rx) = unbounded();
    let (bulk, bulk_rx) = unbounded();
    let budget = match total {
        Some(total) => OutboundBudget::within(limit, window, total),
        None => OutboundBudget::new(limit, window),
    };
    (
        OutboundPrimaryStreamSender {
            control,
            bulk: Some(bulk),
            budget: Some(budget.clone()),
            order: Arc::default(),
        },
        OutboundPrimaryStreamReceiver(BudgetedReceiver {
            control: UnboundedReceiverStream::new(control_rx),
            bulk: Some(UnboundedReceiverStream::new(bulk_rx)),
            budget: Some(budget),
        }),
    )
}

pub struct OutboundPrimaryStreamReceiver(pub BudgetedReceiver);

impl From<UnboundedReceiver<OutboundPacket>> for OutboundPrimaryStreamReceiver {
    fn from(inner: UnboundedReceiver<OutboundPacket>) -> Self {
        Self(BudgetedReceiver {
            control: UnboundedReceiverStream::new(inner),
            bulk: None,
            budget: None,
        })
    }
}

/// The writer's end of a stream's queue. It takes a file payload packet only when no other packet
/// waits, returns each packet's bytes to the budget as it takes them, and ends once the budget is
/// exhausted.
pub struct BudgetedReceiver {
    control: UnboundedReceiverStream<OutboundPacket>,
    bulk: Option<UnboundedReceiverStream<OutboundPacket>>,
    budget: Option<Arc<OutboundBudget>>,
}

impl BudgetedReceiver {
    fn took(
        &self,
        next: Poll<Option<OutboundPacket>>,
        class: Class,
    ) -> Poll<Option<OutboundPacket>> {
        if let (Poll::Ready(Some(packet)), Some(budget)) = (&next, &self.budget) {
            budget.release(packet.body_len(), class);
        }
        next
    }
}

impl futures::Stream for BudgetedReceiver {
    type Item = OutboundPacket;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.budget.as_ref().is_some_and(|b| b.is_exhausted()) {
            return Poll::Ready(None);
        }
        let control = Pin::new(&mut self.control).poll_next(cx);
        if control.is_ready() {
            // A closed control queue means every sender is gone; both queues close together.
            return self.took(control, Class::Control);
        }
        let bulk = match self.bulk.as_mut() {
            // A closed bulk queue waits on the control queue's end.
            Some(bulk) => match Pin::new(bulk).poll_next(cx) {
                Poll::Ready(None) => Poll::Pending,
                next => next,
            },
            None => Poll::Pending,
        };
        self.took(bulk, Class::Bulk)
    }
}

/// A writer's end that goes returns what is still queued to its budget, which a node-wide total
/// would otherwise go on counting.
impl Drop for BudgetedReceiver {
    fn drop(&mut self) {
        let Some(budget) = self.budget.clone() else {
            return;
        };
        let queues = std::iter::once((&mut self.control, Class::Control))
            .chain(self.bulk.as_mut().map(|bulk| (bulk, Class::Bulk)));
        for (queue, class) in queues {
            queue.close();
            while let Ok(packet) = queue.as_mut().try_recv() {
                budget.release(packet.body_len(), class);
            }
        }
    }
}
