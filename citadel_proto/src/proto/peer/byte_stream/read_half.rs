//! The read half: the channel's messages, read as one stream of bytes.

use super::core::{end_of_stream, Unread};
use super::Connection;
use citadel_crypt::ratchets::Ratchet;
use citadel_io::tokio::io::{AsyncRead, ReadBuf};
use futures::Stream;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};

/// The reading half of a [`PeerByteStream`](super::PeerByteStream), from
/// [`PeerByteStream::into_split`](super::PeerByteStream::into_split).
///
/// A read copies from the message received last and keeps the rest for the next read; message
/// boundaries are not visible. Once the channel's messages end, reads return end of file
/// (`Ok(0)`), or, if the peer said why it closed a P2P connection (its negotiation lane's
/// closing reason), an [`io::ErrorKind::ConnectionAborted`] error naming the reason.
pub struct PeerByteReadHalf<R: Ratchet> {
    pub(super) connection: Arc<Connection<R>>,
    pub(super) unread: Unread,
    pub(super) ended: bool,
}

impl<R: Ratchet> PeerByteReadHalf<R> {
    /// Holds the next message, or marks the end; `Pending` while neither has arrived.
    fn poll_next_message(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let next = {
            let mut recv = self.connection.recv.lock();
            ready!(Pin::new(&mut *recv).poll_next(cx))
        };
        match next {
            Some(message) => self.unread.hold(message),
            None => self.ended = true,
        }
        Poll::Ready(())
    }
}

impl<R: Ratchet> AsyncRead for PeerByteReadHalf<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while this.unread.bytes().is_empty() {
            if this.ended {
                let reason = this.connection.closing.as_ref().and_then(|c| c.reason());
                return Poll::Ready(end_of_stream(reason));
            }
            ready!(this.poll_next_message(cx));
        }
        let want = buf.remaining().min(this.unread.bytes().len());
        let n = this.unread.read_into(buf.initialize_unfilled_to(want));
        buf.advance(n);
        Poll::Ready(Ok(()))
    }
}
