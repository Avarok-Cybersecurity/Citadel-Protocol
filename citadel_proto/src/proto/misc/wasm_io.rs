//! ProtocolIO implementation for WebAssembly targets.
//!
//! Uses the browser WebSocket API for C2S connections and WebRTC DataChannels
//! for P2P connections. [`WasmStream`] is an enum over both transports.
#![allow(unsafe_code)]

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use citadel_io::{ProtocolIO, ServerMode, UnreliableDatagram};

use super::wasm_stream::{SendFuture, WasmStream, WasmWebSocketStream};

/// ProtocolIO for WebAssembly targets.
///
/// Uses browser WebSocket for C2S connections.
/// Uses WebRTC DataChannels for P2P connections.
#[derive(Clone)]
pub struct WasmIO;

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

// ── Unreliable socket ───────────────────────────────────────────────

/// WASM UDP socket — errors on all operations (browsers have no raw UDP).
pub struct WasmUnreliableSocket;

impl UnreliableDatagram for WasmUnreliableSocket {
    type Addr = SocketAddr;

    async fn send_to(&self, _buf: &[u8], _addr: &SocketAddr) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "raw UDP not available on WASM",
        ))
    }

    async fn recv_from(&self, _buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "raw UDP not available on WASM",
        ))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "raw UDP not available on WASM",
        ))
    }
}

// ── Configuration types ─────────────────────────────────────────────

/// Client configuration for WASM WebSocket transport.
#[derive(Clone)]
pub struct WasmClientConfig {
    /// Use `wss://` (true) or `ws://` (false). Ignored when `endpoint` is set.
    pub use_tls: bool,
    /// The full WebSocket URL to dial (`wss://org.example.net/citadel`), for a server reached by
    /// hostname and path rather than by the `SocketAddr` the connection settings carry — a server
    /// behind an HTTP edge has no address of its own to dial. When set it wins over `use_tls` and
    /// the address.
    pub endpoint: Option<String>,
    /// Pre-established stream for serverless client mode.
    /// First `connect()` call takes it; subsequent calls use normal WebSocket.
    pub pre_built_stream: Option<std::sync::Arc<std::sync::Mutex<Option<WasmStream>>>>,
}

#[derive(Clone, Debug)]
pub struct WasmOrderedReliableConfig;

#[derive(Clone, Debug)]
pub struct WasmSecureConfig;

/// ICE server configuration for WebRTC connections (STUN and/or TURN).
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct IceServerConfig {
    /// URLs, e.g. `["stun:stun.l.google.com:19302"]` or `["turn:turn.example.com:3478"]`
    pub urls: Vec<String>,
    /// Username (required for TURN, absent for STUN).
    pub username: Option<String>,
    /// Credential (required for TURN, absent for STUN).
    pub credential: Option<String>,
}

/// P2P configuration for WASM — carries ICE servers for WebRTC.
#[derive(Clone, Debug)]
pub struct WasmP2PConfig {
    pub ice_servers: Vec<IceServerConfig>,
}

// ── ProtocolIO impl ─────────────────────────────────────────────────

/// Opens the WebSocket to `url`, unless a stream was handed in; a connection that requires a
/// verified certificate refuses a `ws://` URL, which has none.
async fn dial(
    pre_built: Option<WasmStream>,
    url: String,
    verification: citadel_io::CertVerification,
) -> io::Result<WasmStream> {
    if let Some(stream) = pre_built {
        return Ok(stream);
    }
    if verification.is_required() && !url.starts_with("wss://") {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            citadel_io::error!(citadel_io::ErrorCode::PlaintextOfferRefused).into_string(),
        ));
    }
    WasmWebSocketStream::connect(&url)
        .await
        .map(WasmStream::WebSocket)
}

impl ProtocolIO for WasmIO {
    type Addr = SocketAddr;
    type Stream = WasmStream;
    type Listener = WasmListener;
    type UnreliableSocket = WasmUnreliableSocket;
    type OrderedReliableConfig = WasmOrderedReliableConfig;
    type SecureConfig = WasmSecureConfig;
    type P2PConfig = WasmP2PConfig;
    type ClientConfig = WasmClientConfig;
    type Rng = citadel_io::wasm::rng::WasmRng;

    async fn bind(
        config: ServerMode<Self>,
        _addr: SocketAddr,
    ) -> io::Result<(Self::Listener, SocketAddr)> {
        match config {
            ServerMode::P2P(_p2p_config) => {
                let (_, rx) = citadel_io::tokio::sync::mpsc::unbounded_channel();
                let listener = WasmListener::Rtc(WasmRtcListener { rx });
                // Sentinel addr — WASM has no real bind address.
                Ok((listener, SocketAddr::from(([0, 0, 0, 0], 0))))
            }
            _ => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "WASM server bind requires P2P mode (WebRTC)",
            )),
        }
    }

    /// The browser verifies every `wss://` certificate itself; a connection that requires a
    /// verified certificate refuses a `ws://` URL, which has none.
    fn connect(
        config: &Self::ClientConfig,
        addr: SocketAddr,
        verification: citadel_io::CertVerification,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        let pre_built = config
            .pre_built_stream
            .as_ref()
            .and_then(|m| m.lock().unwrap().take());
        let url = config.endpoint.clone().unwrap_or_else(|| {
            let scheme = if config.use_tls { "wss" } else { "ws" };
            format!("{scheme}://{addr}")
        });
        SendFuture(dial(pre_built, url, verification))
    }

    /// An account's stored URL (`server_endpoint_store`), dialled as given.
    fn connect_endpoint(
        _config: &Self::ClientConfig,
        _addr: SocketAddr,
        endpoint: citadel_io::WebSocketEndpoint,
        verification: citadel_io::CertVerification,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        SendFuture(dial(None, endpoint.to_string(), verification))
    }

    async fn bind_unreliable(_addr: SocketAddr) -> io::Result<Self::UnreliableSocket> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "raw UDP not available on WASM",
        ))
    }

    fn rng() -> Self::Rng {
        citadel_io::wasm::rng::WasmRng
    }

    async fn default_client_config() -> io::Result<Self::ClientConfig> {
        Ok(WasmClientConfig {
            use_tls: false,
            endpoint: None,
            pre_built_stream: None,
        })
    }

    fn server_identity(_config: &ServerMode<Self>) -> Option<String> {
        None
    }

    fn local_addr(_stream: &Self::Stream) -> io::Result<SocketAddr> {
        // Browser streams don't expose local addr; return a sentinel.
        Ok(SocketAddr::from(([127, 0, 0, 1], 0)))
    }

    async fn default_server_config() -> io::Result<ServerMode<Self>> {
        Ok(ServerMode::P2P(WasmP2PConfig {
            ice_servers: Vec::new(),
        }))
    }

    fn from_socket_addr(addr: SocketAddr) -> SocketAddr {
        addr
    }

    fn to_socket_addr(addr: &SocketAddr) -> SocketAddr {
        *addr
    }

    fn addr_port(addr: &SocketAddr) -> u16 {
        addr.port()
    }

    fn peer_addr(_stream: &Self::Stream) -> io::Result<SocketAddr> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "WASM stream has no peer addr",
        ))
    }

    fn take_p2p_connection(_stream: &mut Self::Stream) -> Option<Box<dyn std::any::Any + Send>> {
        None
    }

    fn client_config_to_any(config: &Self::ClientConfig) -> Option<Box<dyn std::any::Any + Send>> {
        Some(Box::new(config.clone()))
    }
}
