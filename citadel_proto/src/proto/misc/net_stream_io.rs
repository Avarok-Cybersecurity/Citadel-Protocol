//! `GenericNetworkStream` as a byte stream, moved out of `net.rs` unchanged: each variant reads
//! and writes through its transport.

use super::GenericNetworkStream;
use citadel_io::tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use std::io::{Error, IoSlice};
use std::ops::DerefMut;
use std::pin::Pin;
use std::task::{Context, Poll};

impl AsyncRead for GenericNetworkStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.deref_mut() {
            Self::OrderedReliable(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::OrderedReliableSecure(stream) => Pin::new(&mut *stream).poll_read(cx, buf),
            Self::P2P(_, recv, ..) => Pin::new(recv).poll_read(cx, buf),
            Self::WebSocket(ws) => Pin::new(ws).poll_read(cx, buf),
            Self::WebTransport(wt) => Pin::new(wt).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for GenericNetworkStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, Error>> {
        match self.deref_mut() {
            Self::OrderedReliable(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::OrderedReliableSecure(stream) => Pin::new(&mut *stream).poll_write(cx, buf),
            Self::P2P(sink, ..) => Pin::new(sink).poll_write(cx, buf).map_err(|err| err.into()),
            Self::WebSocket(ws) => Pin::new(ws).poll_write(cx, buf),
            Self::WebTransport(wt) => Pin::new(wt).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<Result<usize, Error>> {
        match self.deref_mut() {
            Self::OrderedReliable(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
            Self::OrderedReliableSecure(stream) => {
                Pin::new(&mut *stream).poll_write_vectored(cx, bufs)
            }
            Self::P2P(sink, ..) => Pin::new(sink).poll_write_vectored(cx, bufs),
            Self::WebSocket(ws) => Pin::new(ws).poll_write_vectored(cx, bufs),
            Self::WebTransport(wt) => Pin::new(wt).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::OrderedReliable(stream) => stream.is_write_vectored(),
            Self::OrderedReliableSecure(stream) => stream.is_write_vectored(),
            Self::P2P(sink, ..) => sink.is_write_vectored(),
            Self::WebSocket(ws) => ws.is_write_vectored(),
            Self::WebTransport(wt) => wt.is_write_vectored(),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        match self.deref_mut() {
            Self::OrderedReliable(stream) => Pin::new(stream).poll_flush(cx),
            Self::OrderedReliableSecure(stream) => Pin::new(&mut *stream).poll_flush(cx),
            Self::P2P(sink, ..) => Pin::new(sink).poll_flush(cx),
            Self::WebSocket(ws) => Pin::new(ws).poll_flush(cx),
            Self::WebTransport(wt) => Pin::new(wt).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        match self.deref_mut() {
            Self::OrderedReliable(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::OrderedReliableSecure(stream) => Pin::new(&mut *stream).poll_shutdown(cx),
            Self::P2P(sink, ..) => Pin::new(sink).poll_shutdown(cx),
            Self::WebSocket(ws) => Pin::new(ws).poll_shutdown(cx),
            Self::WebTransport(wt) => Pin::new(wt).poll_shutdown(cx),
        }
    }
}
