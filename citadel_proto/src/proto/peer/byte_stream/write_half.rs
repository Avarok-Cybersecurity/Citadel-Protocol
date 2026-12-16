//! The write half: each write becomes at most one message of the channel.

use super::core::ChunkLimit;
use super::Connection;
use crate::error::NetworkError;
use citadel_crypt::ratchets::Ratchet;
use citadel_io::tokio::io::AsyncWrite;
use citadel_types::crypto::SecBuffer;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};

/// The one message being handed to the session; it resolves once the session has taken it.
type InFlight = Pin<Box<dyn Future<Output = Result<(), NetworkError>> + Send + Sync>>;

/// The writing half of a [`PeerByteStream`](super::PeerByteStream), from
/// [`PeerByteStream::into_split`](super::PeerByteStream::into_split).
///
/// A write sends up to the stream's chunk length of its bytes as one message and reports that
/// many written. The message is handed to the session while the next write waits for it, so at
/// most one message is held here; the session takes it only when the connection's send credit
/// allows, so a writer that outruns its connection is held there (the write is `Pending`).
/// [`AsyncWriteExt::flush`](citadel_io::tokio::io::AsyncWriteExt::flush) returns once the session
/// has taken every message written. A message still being handed over when this half is dropped
/// is not sent: flush or shut down first.
pub struct PeerByteWriteHalf<R: Ratchet> {
    pub(super) connection: Arc<Connection<R>>,
    pub(super) limit: ChunkLimit,
    pub(super) in_flight: Option<InFlight>,
    pub(super) shut: bool,
}

impl<R: Ratchet> PeerByteWriteHalf<R> {
    /// The most bytes one write sends, as one message.
    pub fn max_chunk_len(&self) -> usize {
        self.limit.len()
    }

    /// Waits for the message being handed over, if there is one; its failure is this call's.
    fn poll_in_flight(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(in_flight) = self.in_flight.as_mut() {
            let sent = ready!(in_flight.as_mut().poll(cx));
            self.in_flight = None;
            sent.map_err(io::Error::other)?;
        }
        Poll::Ready(Ok(()))
    }
}

fn send<R: Ratchet>(connection: Arc<Connection<R>>, message: SecBuffer) -> InFlight {
    Box::pin(async move { connection.send.lock().await.send(message).await })
}

fn shut_down() -> io::Error {
    io::Error::new(
        io::ErrorKind::BrokenPipe,
        "this byte stream's write half was shut down",
    )
}

impl<R: Ratchet> AsyncWrite for PeerByteWriteHalf<R> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.shut {
            return Poll::Ready(Err(shut_down()));
        }
        ready!(this.poll_in_flight(cx))?;
        let chunk = this.limit.chunk(buf);
        if chunk.is_empty() {
            return Poll::Ready(Ok(0));
        }
        this.in_flight = Some(send(this.connection.clone(), SecBuffer::from(chunk)));
        // Started now, so the message is on its way before the next write or flush; a send that
        // fails at once fails this write.
        match this.poll_in_flight(cx) {
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            _ => Poll::Ready(Ok(chunk.len())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_in_flight(cx)
    }

    /// Flushes, then refuses every later write. The channel has no half-close, so nothing is
    /// sent: the peer reads the end once this end's stream (both halves) is dropped.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_in_flight(cx))?;
        this.shut = true;
        Poll::Ready(Ok(()))
    }
}
