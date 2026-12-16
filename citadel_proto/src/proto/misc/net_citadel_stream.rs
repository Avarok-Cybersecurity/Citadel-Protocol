//! `GenericNetworkStream` as a [`CitadelStream`]: TCP, QUIC and WebTransport split into their own
//! independent halves; TLS and the WebSocket stay whole behind `tokio::io::split`'s lock, since
//! each runs one protocol state for both directions.

use super::GenericNetworkStream;
use crate::proto::misc::citadel_stream::CitadelStream;
use crate::proto::misc::native_webtransport::WebTransportHandles;
use citadel_io::tokio::io::{split, AsyncRead, AsyncWrite, ReadBuf, ReadHalf, WriteHalf};
use citadel_io::tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use citadel_wire::exports::{Connection, Endpoint, RecvStream, SendStream};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

/// The reading half of a [`GenericNetworkStream`].
pub enum GenericReadHalf {
    Tcp(OwnedReadHalf),
    Quic(RecvStream, QuicHandles),
    WebTransport(wtransport::RecvStream, WebTransportHandles),
    Locked(ReadHalf<GenericNetworkStream>),
}

/// The writing half of a [`GenericNetworkStream`].
pub enum GenericWriteHalf {
    Tcp(OwnedWriteHalf),
    Quic(SendStream, QuicHandles),
    WebTransport(wtransport::SendStream, WebTransportHandles),
    Locked(WriteHalf<GenericNetworkStream>),
}

/// The endpoint and connection a QUIC stream pair came with. Each half holds them, so they live
/// until both halves are gone, as they did while one stream held them.
pub struct QuicHandles {
    _endpoint: Endpoint,
    _connection: Option<Connection>,
}

impl CitadelStream for GenericNetworkStream {
    type ReadHalf = GenericReadHalf;
    type WriteHalf = GenericWriteHalf;

    fn into_split(self) -> (GenericReadHalf, GenericWriteHalf) {
        match self {
            Self::OrderedReliable(tcp) => {
                let (read, write) = tcp.into_split();
                (GenericReadHalf::Tcp(read), GenericWriteHalf::Tcp(write))
            }
            Self::P2P(send, recv, endpoint, connection, _) => {
                let handles = || QuicHandles {
                    _endpoint: endpoint.clone(),
                    _connection: connection.clone(),
                };
                (
                    GenericReadHalf::Quic(recv, handles()),
                    GenericWriteHalf::Quic(send, handles()),
                )
            }
            Self::WebTransport(stream) => {
                let (recv, send, handles) = stream.into_halves();
                (
                    GenericReadHalf::WebTransport(recv, handles.clone()),
                    GenericWriteHalf::WebTransport(send, handles),
                )
            }
            shared @ (Self::OrderedReliableSecure(_) | Self::WebSocket(_)) => {
                let (read, write) = split(shared);
                (
                    GenericReadHalf::Locked(read),
                    GenericWriteHalf::Locked(write),
                )
            }
        }
    }
}

impl AsyncRead for GenericReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(read) => Pin::new(read).poll_read(cx, buf),
            Self::Quic(recv, _) => Pin::new(recv).poll_read(cx, buf),
            Self::WebTransport(recv, _) => Pin::new(recv).poll_read(cx, buf),
            Self::Locked(read) => Pin::new(read).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for GenericWriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(write) => Pin::new(write).poll_write(cx, buf),
            Self::Quic(send, _) => Pin::new(send).poll_write(cx, buf).map_err(io::Error::from),
            Self::WebTransport(send, _) => Pin::new(send).poll_write(cx, buf),
            Self::Locked(write) => Pin::new(write).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(write) => Pin::new(write).poll_flush(cx),
            Self::Quic(send, _) => Pin::new(send).poll_flush(cx),
            Self::WebTransport(send, _) => Pin::new(send).poll_flush(cx),
            Self::Locked(write) => Pin::new(write).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(write) => Pin::new(write).poll_shutdown(cx),
            Self::Quic(send, _) => Pin::new(send).poll_shutdown(cx),
            Self::WebTransport(send, _) => Pin::new(send).poll_shutdown(cx),
            Self::Locked(write) => Pin::new(write).poll_shutdown(cx),
        }
    }
}
