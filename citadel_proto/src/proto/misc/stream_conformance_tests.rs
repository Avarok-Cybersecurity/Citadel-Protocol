//! The byte-stream conformance suite over every C2S transport a native node accepts: TCP, the
//! WebSocket listener and the WebTransport listener, each dialled the way a client dials it.

use super::stream_conformance::{full_suite, Connect};
use crate::proto::misc::native_io::NativeClientConfig;
use crate::proto::misc::net::{GenericNetworkListener, GenericNetworkStream};
use citadel_io::tokio::net::{TcpListener, TcpStream};
use citadel_io::tokio_stream::StreamExt;
use citadel_io::{
    CertVerification, WebSocketEndpoint, WebTransportEndpoint, WebTransportListen,
    WebTransportTimings,
};
use std::time::Duration;

/// Test values: a keep-alive well inside the idle timeout, both short enough that a dropped
/// peer is noticed within the suite's patience.
pub(crate) const TEST_TIMINGS: WebTransportTimings = WebTransportTimings {
    keep_alive: Duration::from_secs(1),
    max_idle: Duration::from_secs(5),
};

/// A node's listeners spawn their per-connection work with `spawn!`, which is task-local in a
/// single-threaded build, so the suite runs where a node does: in a `LocalSet`.
pub(crate) fn run(test: impl std::future::Future<Output = ()>) {
    citadel_io::tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(citadel_io::tokio::task::LocalSet::new().run_until(test))
}

pub(crate) async fn accept_one(listener: &mut GenericNetworkListener) -> GenericNetworkStream {
    listener
        .next()
        .await
        .expect("the listener ended")
        .expect("an accepted stream")
        .0
}

struct Tcp;

impl Connect for Tcp {
    type Client = TcpStream;
    type Server = TcpStream;
    async fn connect(&mut self) -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, accepted) =
            citadel_io::tokio::join!(TcpStream::connect(addr), listener.accept());
        (client.unwrap(), accepted.unwrap().0)
    }
}

pub(crate) struct WebSocket {
    listener: GenericNetworkListener,
    endpoint: WebSocketEndpoint,
}

/// A WebSocket listener on a loopback port, dialled as `ws://`.
pub(crate) async fn websocket_listener() -> WebSocket {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = tcp.local_addr().unwrap().port();
    let listener = GenericNetworkListener::new_websocket(tcp).unwrap();
    let endpoint = WebSocketEndpoint::parse(&format!("ws://127.0.0.1:{port}/")).unwrap();
    WebSocket { listener, endpoint }
}

impl Connect for WebSocket {
    type Client = GenericNetworkStream;
    type Server = GenericNetworkStream;
    async fn connect(&mut self) -> (GenericNetworkStream, GenericNetworkStream) {
        let client_config = NativeClientConfig::accepting_any_certificate();
        let dial = super::native_ws_connect::c2s_connect_endpoint(
            None,
            &self.endpoint,
            &client_config,
            CertVerification::SelfSignedAccepted,
        );
        let (client, server) = citadel_io::tokio::join!(dial, accept_one(&mut self.listener));
        (client.expect("WebSocket dial"), server)
    }
}

pub(crate) struct WebTransport {
    pub(crate) listener: GenericNetworkListener,
    pub(crate) endpoint: WebTransportEndpoint,
}

impl Connect for WebTransport {
    type Client = GenericNetworkStream;
    type Server = GenericNetworkStream;
    async fn connect(&mut self) -> (GenericNetworkStream, GenericNetworkStream) {
        let client_config = NativeClientConfig::accepting_any_certificate();
        let dial = super::native_wt_connect::c2s_connect_webtransport(
            None,
            &self.endpoint,
            &client_config,
            CertVerification::SelfSignedAccepted,
            TEST_TIMINGS,
        );
        let (client, server) = citadel_io::tokio::join!(dial, accept_one(&mut self.listener));
        let client = client.expect("WebTransport dial");
        assert!(matches!(client, GenericNetworkStream::WebTransport(..)));
        assert!(matches!(server, GenericNetworkStream::WebTransport(..)));
        (client, server)
    }
}

/// A listener on a loopback port with a fresh self-signed identity (the dial accepts any).
pub(crate) fn webtransport_listen() -> WebTransportListen {
    let identity = wtransport::Identity::self_signed(["localhost", "127.0.0.1", "::1"]).unwrap();
    WebTransportListen {
        addr: "127.0.0.1:0".parse().unwrap(),
        certificate_chain_der: identity
            .certificate_chain()
            .as_slice()
            .iter()
            .map(|cert| cert.der().to_vec())
            .collect(),
        private_key_pkcs8_der: identity.private_key().secret_der().to_vec(),
        timings: TEST_TIMINGS,
    }
}

pub(crate) fn webtransport_listener() -> WebTransport {
    webtransport_listener_at("127.0.0.1:0".parse().unwrap(), "127.0.0.1")
        .expect("bind the WebTransport listener")
}

/// A listener on `addr`, dialled as `host` (a name, or an address as a URL writes it).
pub(crate) fn webtransport_listener_at(
    addr: std::net::SocketAddr,
    host: &str,
) -> std::io::Result<WebTransport> {
    let listener = GenericNetworkListener::new_webtransport(WebTransportListen {
        addr,
        ..webtransport_listen()
    })?;
    let port = listener.local_addr()?.port();
    let endpoint = WebTransportEndpoint::parse(&format!("https://{host}:{port}/")).unwrap();
    Ok(WebTransport { listener, endpoint })
}

#[test]
fn tcp_passes_the_stream_suite() {
    run(full_suite(&mut Tcp));
}

#[test]
fn the_websocket_listener_passes_the_stream_suite() {
    run(async { full_suite(&mut websocket_listener().await).await });
}

#[test]
fn the_webtransport_listener_passes_the_stream_suite() {
    run(async { full_suite(&mut webtransport_listener()).await });
}
