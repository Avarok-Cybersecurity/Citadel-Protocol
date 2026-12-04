//! ProtocolIO implementation for WebAssembly targets.
//!
//! Uses the browser WebSocket API for C2S connections and WebRTC DataChannels
//! for P2P connections. [`WasmStream`] is an enum over both transports.
#![allow(unsafe_code)]

use std::future::Future;
use std::io;
use std::net::SocketAddr;

use citadel_io::{ProtocolIO, ServerMode, UnreliableDatagram};

use super::wasm_stream::{SendFuture, WasmStream, WasmWebSocketStream};

/// ProtocolIO for WebAssembly targets: browser WebSockets for C2S, WebRTC DataChannels for P2P.
#[derive(Clone)]
pub struct WasmIO;

pub use super::wasm_listener::{WasmConnectionInjector, WasmListener, WasmRtcListener};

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
    /// Who holds this node's WebRTC objects for a direct P2P path: [`PageRtcHost`] where the
    /// node runs in a realm with `RtcPeerConnection` (a page), a host that reaches a page from a
    /// Worker, or [`NoRtcHost`] for none (peers stay on the server relay). See `wasm_rtc_host.rs`.
    ///
    /// [`PageRtcHost`]: super::wasm_rtc_page::PageRtcHost
    /// [`NoRtcHost`]: super::wasm_rtc_host::NoRtcHost
    pub rtc_host: std::sync::Arc<dyn super::wasm_rtc_host::RtcHost>,
    /// When a direct P2P route earns traffic and when it is demoted (`peer::direct_probe`).
    pub direct_path: crate::proto::peer::direct_probe::DirectPathPolicy,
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

/// A connection that requires a verified certificate dials `wss://` only.
fn refuse_plaintext(url: &str, verification: citadel_io::CertVerification) -> io::Result<()> {
    if verification.is_required() && !url.starts_with("wss://") {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            citadel_io::error!(citadel_io::ErrorCode::PlaintextOfferRefused).into_string(),
        ));
    }
    Ok(())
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
        SendFuture(async move {
            if let Some(stream) = pre_built {
                return Ok(stream);
            }
            refuse_plaintext(&url, verification)?;
            WasmWebSocketStream::connect(&url)
                .await
                .map(WasmStream::WebSocket)
        })
    }

    /// The browser resolves the URL's hostname and verifies its `wss://` certificate itself; a
    /// connection that requires a verified certificate refuses a `ws://` URL, which has none.
    fn connect_endpoint(
        _config: &Self::ClientConfig,
        _addr: SocketAddr,
        endpoint: citadel_io::WebSocketEndpoint,
        verification: citadel_io::CertVerification,
    ) -> impl Future<Output = io::Result<Self::Stream>> + Send {
        SendFuture(async move {
            refuse_plaintext(endpoint.as_str(), verification)?;
            WasmWebSocketStream::connect(endpoint.as_str())
                .await
                .map(WasmStream::WebSocket)
        })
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
            // The SDK's browser default has always held WebRTC in the node's own realm. A node
            // in a Worker has no RtcPeerConnection and must configure its host explicitly.
            rtc_host: std::sync::Arc::new(super::wasm_rtc_page::PageRtcHost),
            direct_path: crate::proto::peer::direct_probe::DirectPathPolicy::CONSERVATIVE,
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
