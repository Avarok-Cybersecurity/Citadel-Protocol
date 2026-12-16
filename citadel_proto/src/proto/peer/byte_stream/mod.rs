//! A [`PeerChannel`] read and written as a byte stream: see [`PeerByteStream`].

mod core;
mod read_half;
mod write_half;

pub use read_half::PeerByteReadHalf;
pub use write_half::PeerByteWriteHalf;

pub use crate::proto::send_credit::SEND_CREDIT_BYTES;

use crate::error::NetworkError;
use crate::proto::peer::channel::{PeerChannel, PeerChannelRecvHalf, PeerChannelSendHalf};
use crate::proto::peer::negotiation::reason::PeerClosing;
use citadel_crypt::ratchets::Ratchet;
use citadel_io::tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

/// The largest chunk a stream may send as one message: the connection's whole send credit, so no
/// one message is larger than the credit window.
pub const MAX_STREAM_CHUNK_LEN: usize = SEND_CREDIT_BYTES;

/// A chunk length that suits most streams: a sixty-fourth of the send credit (64 KiB), so the
/// credit holds many messages in flight while each stays small enough to interleave with the
/// connection's other traffic.
pub const RECOMMENDED_STREAM_CHUNK_LEN: usize = SEND_CREDIT_BYTES / 64;

/// The channel both halves share; it closes, by the channel's own drop, once both are dropped.
pub(crate) struct Connection<R: Ratchet> {
    send: citadel_io::tokio::sync::Mutex<PeerChannelSendHalf<R>>,
    recv: citadel_io::Mutex<PeerChannelRecvHalf<R>>,
    /// The reason a P2P peer gave for closing; `None` on a client-server channel.
    closing: Option<PeerClosing>,
}

/// A [`PeerChannel`] read and written as a byte stream.
///
/// It reads and writes a [`PeerChannel`] -- client-server or P2P, they are the same type -- like a
/// TCP stream, through tokio's [`AsyncRead`] and [`AsyncWrite`]. It is an
/// adapter over the channel, not a new protocol: each write becomes at most one ordinary message
/// of at most the stream's chunk length, and reads return the received messages' bytes in order,
/// with their boundaries erased. A peer may read the messages directly, or write messages that
/// this end reads as bytes.
///
/// - **Chunk length.** Required, with no default: [`RECOMMENDED_STREAM_CHUNK_LEN`] suits most
///   streams; [`MAX_STREAM_CHUNK_LEN`] is the largest allowed.
/// - **Backpressure.** A write waits while the message before it is being handed to the session,
///   which takes it only within the connection's send credit ([`SEND_CREDIT_BYTES`]); the credit
///   comes back as messages reach the connection's stream, which takes them only within its flow
///   window. So a writer that outruns its connection is held, and what it leaves queued at this
///   end is bounded by those two windows and one chunk. The channel has no end-to-end flow
///   control: a peer whose application stops reading does not hold the writer back.
/// - **End.** [`AsyncWrite::poll_shutdown`] flushes and refuses later writes; the channel has no
///   half-close, so the peer reads the end (`Ok(0)`) once the connection closes: on a P2P
///   channel, when this end's stream is dropped (both halves), as dropping the channel's receive
///   half disconnects; on a client-server channel, when the session ends. A P2P peer that closed
///   for a stated reason reads as an [`std::io::ErrorKind::ConnectionAborted`] error instead.
/// - **Blocking.** Off the browser, `into_blocking` gives `std::io::Read` and `Write` through
///   tokio-util's `SyncIoBridge`; see there for where it may be used.
pub struct PeerByteStream<R: Ratchet> {
    read: PeerByteReadHalf<R>,
    write: PeerByteWriteHalf<R>,
}

impl<R: Ratchet> PeerByteStream<R> {
    /// Each write sends at most `max_chunk_len` bytes as one message: from 1 to
    /// [`MAX_STREAM_CHUNK_LEN`]; [`RECOMMENDED_STREAM_CHUNK_LEN`] suits most streams.
    pub fn new(channel: PeerChannel<R>, max_chunk_len: usize) -> Result<Self, NetworkError> {
        let limit = core::ChunkLimit::new(max_chunk_len)?;
        let closing = channel.peer_closing();
        let (send, recv) = channel.split();
        let connection = Arc::new(Connection {
            send: citadel_io::tokio::sync::Mutex::new(send),
            recv: citadel_io::Mutex::new(recv),
            closing,
        });
        Ok(Self {
            read: PeerByteReadHalf {
                connection: connection.clone(),
                unread: core::Unread::default(),
                ended: false,
            },
            write: PeerByteWriteHalf {
                connection,
                limit,
                in_flight: None,
                shut: false,
            },
        })
    }

    /// Splits the stream into halves that read and write independently, each movable to its own
    /// task, as [`tokio::net::TcpStream::into_split`](citadel_io::tokio::net::TcpStream) does.
    /// The connection closes once both are dropped.
    pub fn into_split(self) -> (PeerByteReadHalf<R>, PeerByteWriteHalf<R>) {
        (self.read, self.write)
    }

    /// The most bytes one write sends, as one message.
    pub fn max_chunk_len(&self) -> usize {
        self.write.max_chunk_len()
    }

    /// Blocking `std::io::Read` and `Write` over this stream, through tokio-util's
    /// [`SyncIoBridge`](citadel_io::tokio_util::io::SyncIoBridge): each call blocks the calling
    /// thread on `runtime`, which must be the runtime running this stream's node.
    ///
    /// Only from a thread that may block, such as one from
    /// [`spawn_blocking`](citadel_io::tokio::task::spawn_blocking): never from an async task,
    /// where it panics or stalls the runtime. On a current-thread runtime another thread must be
    /// driving that runtime meanwhile. Not on wasm32.
    #[cfg(not(target_family = "wasm"))]
    pub fn into_blocking(
        self,
        runtime: citadel_io::tokio::runtime::Handle,
    ) -> citadel_io::tokio_util::io::SyncIoBridge<Self> {
        citadel_io::tokio_util::io::SyncIoBridge::new_with_handle(self, runtime)
    }
}

impl<R: Ratchet> AsyncRead for PeerByteStream<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().read).poll_read(cx, buf)
    }
}

impl<R: Ratchet> AsyncWrite for PeerByteStream<R> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().write).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().write).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().write).poll_shutdown(cx)
    }
}
