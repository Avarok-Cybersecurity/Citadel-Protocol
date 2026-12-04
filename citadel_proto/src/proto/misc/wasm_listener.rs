//! The WASM listener types. Split out of `wasm_io.rs` (exact piecewise copy) to respect the
//! file-size limit.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use super::wasm_stream::WasmStream;

// ── Listener ────────────────────────────────────────────────────────

/// WASM listener — yields completed WebRTC DataChannel connections.
pub enum WasmListener {
    /// Client-only stub; never yields connections.
    Stub,
    /// WebRTC-backed listener yielding DataChannel connections via signaling.
    Rtc(WasmRtcListener),
}

impl futures::Stream for WasmListener {
    type Item = io::Result<(WasmStream, SocketAddr)>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.get_mut() {
            Self::Stub => Poll::Pending,
            Self::Rtc(rtc) => Pin::new(rtc).poll_next(cx),
        }
    }
}

impl Unpin for WasmListener {}

/// Receives completed WebRTC DataChannel connections from the signaling layer.
pub struct WasmRtcListener {
    pub rx: citadel_io::tokio::sync::mpsc::UnboundedReceiver<io::Result<(WasmStream, SocketAddr)>>,
}

impl futures::Stream for WasmRtcListener {
    type Item = io::Result<(WasmStream, SocketAddr)>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

impl Unpin for WasmRtcListener {}

impl WasmListener {
    /// A listener fed by the host rather than by signaling: every stream handed to the returned
    /// [`WasmConnectionInjector`] is yielded as an inbound connection. This is how a server node
    /// runs where the host accepts sockets itself (a Workers Durable Object accepting the server
    /// half of a `WebSocketPair`). The listener ends — and the node with it — once every injector
    /// is dropped, so the host keeps one for as long as the node should accept connections.
    pub fn injected() -> (WasmConnectionInjector, Self) {
        let (tx, rx) = citadel_io::tokio::sync::mpsc::unbounded_channel();
        (
            WasmConnectionInjector { tx },
            Self::Rtc(WasmRtcListener { rx }),
        )
    }
}

/// The sending half of [`WasmListener::injected`].
#[derive(Clone)]
pub struct WasmConnectionInjector {
    tx: citadel_io::tokio::sync::mpsc::UnboundedSender<io::Result<(WasmStream, SocketAddr)>>,
}

impl WasmConnectionInjector {
    /// Hand the node an accepted stream. `peer_addr` is what the node records as the remote end;
    /// a host that cannot see one passes a sentinel. Fails once the node has stopped listening.
    pub fn inject(&self, stream: WasmStream, peer_addr: SocketAddr) -> io::Result<()> {
        self.tx.send(Ok((stream, peer_addr))).map_err(|_| {
            io::Error::new(
                io::ErrorKind::BrokenPipe,
                "the node is no longer accepting connections",
            )
        })
    }
}
