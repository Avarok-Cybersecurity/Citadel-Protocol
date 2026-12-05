//! The WASM transport's configuration types, moved out of `wasm_io.rs`.

use super::wasm_stream::WasmStream;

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
    /// Where servers also answer WebTransport, raced against their WebSocket; `None` dials the
    /// WebSocket alone. Set by `NodeBuilder::with_webtransport_routes`.
    pub webtransport: Option<citadel_io::WebTransportRoutes>,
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
