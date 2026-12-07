//! WebTransport settings a node is built with, on every platform: a server's listener, and a
//! client's routes. Each is an explicit choice with no defaults: a node without them behaves as
//! before, WebSocket only.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use crate::{WebSocketEndpoint, WebTransportEndpoint};

/// How a WebTransport connection notices a peer that went away. Both are required: QUIC's own
/// defaults would leave a vanished browser's session open for as long as nothing is sent.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct WebTransportTimings {
    /// How often an idle connection sends a keep-alive. Shorter than `max_idle`.
    pub keep_alive: Duration,
    /// How long a connection may hear nothing before it is closed.
    pub max_idle: Duration,
}

/// A server's WebTransport listener: where it binds (UDP), the TLS identity browsers verify for
/// its hostname, and its timings. The identity is DER: the certificate chain, leaf first, and
/// the PKCS#8 private key. There is no self-signed default; a browser refuses one unless it is
/// pinned by hash, so the identity is always the caller's choice.
pub struct WebTransportListen {
    pub addr: std::net::SocketAddr,
    pub certificate_chain_der: Vec<Vec<u8>>,
    pub private_key_pkcs8_der: Vec<u8>,
    pub timings: WebTransportTimings,
}

impl fmt::Debug for WebTransportListen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebTransportListen")
            .field("addr", &self.addr)
            .field("certificates", &self.certificate_chain_der.len())
            .field("timings", &self.timings)
            .finish_non_exhaustive()
    }
}

/// A node's WebTransport: a server's listener, a client's routes, either or neither. Neither is
/// what a node had before WebTransport existed: WebSocket only.
#[derive(Debug)]
pub struct WebTransportSetup {
    pub listener: Option<WebTransportListen>,
    pub routes: Option<WebTransportRoutes>,
}

impl WebTransportSetup {
    /// No WebTransport at all, stated rather than defaulted.
    pub const NONE: Self = Self {
        listener: None,
        routes: None,
    };
}

type Route = dyn Fn(&WebSocketEndpoint) -> Option<WebTransportEndpoint> + Send + Sync;

/// A client's WebTransport routes. A server stays known by its WebSocket URL everywhere; this
/// says where, if anywhere, the same server also answers WebTransport, and how long WebTransport
/// is tried alone before the WebSocket is dialled beside it.
#[derive(Clone)]
pub struct WebTransportRoutes {
    route: Arc<Route>,
    head_start: Duration,
    timings: WebTransportTimings,
}

impl WebTransportRoutes {
    /// `route` maps a server's WebSocket URL to its WebTransport URL, or `None` for a server with
    /// none. `head_start` is how long WebTransport runs alone. `timings` apply to native dials;
    /// a browser's WebTransport keeps its own.
    pub fn new(
        route: impl Fn(&WebSocketEndpoint) -> Option<WebTransportEndpoint> + Send + Sync + 'static,
        head_start: Duration,
        timings: WebTransportTimings,
    ) -> Self {
        Self {
            route: Arc::new(route),
            head_start,
            timings,
        }
    }

    /// The WebTransport route of the server known as `websocket`, if it has one.
    pub fn route_for(&self, websocket: &WebSocketEndpoint) -> Option<WebTransportEndpoint> {
        (self.route)(websocket)
    }

    pub fn head_start(&self) -> Duration {
        self.head_start
    }

    pub fn timings(&self) -> WebTransportTimings {
        self.timings
    }
}

impl fmt::Debug for WebTransportRoutes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebTransportRoutes")
            .field("head_start", &self.head_start)
            .field("timings", &self.timings)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TIMINGS: WebTransportTimings = WebTransportTimings {
        keep_alive: Duration::from_secs(4),
        max_idle: Duration::from_secs(30),
    };

    #[test]
    fn a_listener_prints_its_address_and_certificate_count_never_its_key() {
        let listen = WebTransportListen {
            addr: "127.0.0.1:4433".parse().unwrap(),
            certificate_chain_der: vec![vec![0x30, 0x82], vec![0x30, 0x83]],
            private_key_pkcs8_der: b"PRIVATE-KEY-BYTES".to_vec(),
            timings: TIMINGS,
        };
        let printed = format!("{listen:?}");
        assert!(printed.contains("127.0.0.1:4433") && printed.contains("certificates: 2"));
        assert!(
            !printed.contains("80, 82, 73") && !printed.contains("PRIVATE"),
            "{printed}"
        );
    }

    #[test]
    fn routes_map_each_server_and_print_their_timing_only() {
        let routes = WebTransportRoutes::new(
            |ws: &WebSocketEndpoint| {
                (ws.host() == "acme.work.example")
                    .then(|| WebTransportEndpoint::parse("https://acme.wt.example/").unwrap())
            },
            Duration::from_millis(300),
            TIMINGS,
        );
        let acme = WebSocketEndpoint::parse("wss://acme.work.example/").unwrap();
        let other = WebSocketEndpoint::parse("wss://other.example/").unwrap();
        let route = routes.route_for(&acme).expect("acme has a route");
        assert_eq!(route.as_str(), "https://acme.wt.example/");
        assert!(routes.route_for(&other).is_none());
        assert_eq!(
            (routes.head_start(), routes.timings()),
            (Duration::from_millis(300), TIMINGS)
        );
        let printed = format!("{routes:?}");
        assert!(
            printed.contains("300ms") && printed.contains("max_idle"),
            "{printed}"
        );
    }
}
