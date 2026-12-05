//! A deliberate stop sends what the session already accepted. Each of the session's message
//! senders holds a [`Draining`] for as long as it may still take work; once stopped, it sends the
//! requests it took and waits for the writer to put them on the socket, then lets it go. The
//! stream's writer stays up until every sender has let go (`link::swap::run_one`). Both waits end
//! at [`DRAIN_DEADLINE`], so a dead stream ends the stop instead of holding it. The other end
//! holds up its part: a write that fails because the peer closed does not drop what the peer sent
//! before closing; the reader takes it first, within the same deadline.

use std::sync::Arc;
use std::time::Duration;

use citadel_io::tokio::sync::watch;

use crate::proto::outbound_primary::OutboundPrimaryStreamSender;

/// How long a deliberate stop waits for what the session accepted to reach the socket. Under the
/// node's one second wait for its sessions to be released, which a drain must not outlast.
pub(crate) const DRAIN_DEADLINE: Duration = Duration::from_millis(500);

/// The number of the session's message senders that have not drained yet.
#[derive(Clone)]
pub(crate) struct OutboundDrain(Arc<watch::Sender<usize>>);

/// One sender's claim on the stream's writer; dropping it says the sender has drained.
pub(crate) struct Draining(Arc<watch::Sender<usize>>);

impl OutboundDrain {
    pub(crate) fn new() -> Self {
        Self(Arc::new(watch::channel(0).0))
    }

    /// Taken before the sender can accept anything, so no accepted request goes uncounted.
    pub(crate) fn sender(&self) -> Draining {
        self.0.send_modify(|pending| *pending += 1);
        Draining(self.0.clone())
    }

    /// Resolves once every sender has drained, or at [`DRAIN_DEADLINE`]. True if they all did.
    pub(crate) async fn settled(&self) -> bool {
        let mut pending = self.0.subscribe();
        let drained = citadel_io::time::timeout(DRAIN_DEADLINE, pending.wait_for(|n| *n == 0))
            .await
            .is_ok_and(|seen| seen.is_ok());
        drained
    }
}

impl OutboundDrain {
    /// Resolves once every sender has drained and `stream`'s writer has flushed what they had
    /// queued on it before letting go, or at [`DRAIN_DEADLINE`]. A sender that sent everything
    /// before the stop has nothing left to confirm, yet its frames may still wait in the queue.
    pub(crate) async fn flushed(&self, stream: Option<OutboundPrimaryStreamSender>) -> bool {
        let mut pending = self.0.subscribe();
        let drained = async {
            pending.wait_for(|n| *n == 0).await.is_ok()
                && match stream {
                    Some(stream) => stream.flushed().await,
                    None => true,
                }
        };
        citadel_io::time::timeout(DRAIN_DEADLINE, drained)
            .await
            .unwrap_or(false)
    }
}

impl Drop for Draining {
    fn drop(&mut self) {
        self.0
            .send_modify(|pending| *pending = pending.saturating_sub(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use citadel_io::tokio;

    #[tokio::test]
    async fn a_stop_with_no_senders_is_settled_at_once() {
        assert!(OutboundDrain::new().settled().await);
    }

    #[tokio::test]
    async fn a_stop_waits_for_every_sender_to_drain() {
        let drain = OutboundDrain::new();
        let (first, second) = (drain.sender(), drain.sender());
        let settled = citadel_io::spawn(async move { drain.settled().await });
        drop(first);
        tokio::task::yield_now().await;
        assert!(
            !settled.is_finished(),
            "settled with a sender still draining"
        );
        drop(second);
        assert!(settled.await.unwrap());
    }

    #[tokio::test]
    async fn a_stop_with_no_stream_is_flushed_once_its_senders_drain() {
        let drain = OutboundDrain::new();
        let sender = drain.sender();
        let flushed = citadel_io::spawn({
            let drain = drain.clone();
            async move { drain.flushed(None).await }
        });
        tokio::task::yield_now().await;
        assert!(
            !flushed.is_finished(),
            "flushed with a sender still draining"
        );
        drop(sender);
        assert!(flushed.await.unwrap());
    }

    #[tokio::test]
    async fn a_stop_waits_for_the_writer_to_flush_what_was_queued() {
        use crate::proto::outbound_sender::{
            unbounded, OutboundPacket, OutboundPrimaryStreamSender,
        };
        use futures::StreamExt;
        let (tx, rx) = unbounded();
        let stream = OutboundPrimaryStreamSender::from(tx);
        let mut writer = crate::proto::outbound_sender::OutboundPrimaryStreamReceiver::from(rx);
        let drain = OutboundDrain::new();
        let flushed = citadel_io::spawn(async move { drain.flushed(Some(stream)).await });
        let Some(OutboundPacket::Flush(ack)) = writer.0.next().await else {
            panic!("the stop did not ask the writer to flush");
        };
        assert!(!flushed.is_finished(), "flushed before the writer did");
        ack.send(()).unwrap();
        assert!(flushed.await.unwrap());
    }

    #[tokio::test]
    async fn a_stop_whose_writer_is_gone_is_not_flushed() {
        let (tx, rx) = crate::proto::outbound_sender::unbounded();
        drop(rx);
        let stream = crate::proto::outbound_primary::OutboundPrimaryStreamSender::from(tx);
        assert!(!OutboundDrain::new().flushed(Some(stream)).await);
    }

    #[tokio::test(start_paused = true)]
    async fn a_sender_that_never_drains_ends_the_wait_at_the_deadline() {
        let drain = OutboundDrain::new();
        let _stuck = drain.sender();
        assert!(!drain.settled().await);
    }
}
