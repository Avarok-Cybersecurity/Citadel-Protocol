//! `WasmStream` as a byte stream, moved out of `wasm_stream.rs`: each variant reads and writes
//! through its transport.

use super::WasmStream;
use citadel_io::tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

impl AsyncRead for WasmStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::WebSocket(ws) => Pin::new(ws).poll_read(cx, buf),
            Self::DataChannel(dc) => Pin::new(dc).poll_read(cx, buf),
            Self::WebTransport(wt) => Pin::new(wt).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for WasmStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::WebSocket(ws) => Pin::new(ws).poll_write(cx, buf),
            Self::DataChannel(dc) => Pin::new(dc).poll_write(cx, buf),
            Self::WebTransport(wt) => Pin::new(wt).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::WebSocket(ws) => Pin::new(ws).poll_flush(cx),
            Self::DataChannel(dc) => Pin::new(dc).poll_flush(cx),
            Self::WebTransport(wt) => Pin::new(wt).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::WebSocket(ws) => Pin::new(ws).poll_shutdown(cx),
            Self::DataChannel(dc) => Pin::new(dc).poll_shutdown(cx),
            Self::WebTransport(wt) => Pin::new(wt).poll_shutdown(cx),
        }
    }
}
