#![cfg(not(target_family = "wasm"))]
//! A native client reaches a server over the server's WebTransport route (R6). The server stays
//! known by its WebSocket URL; the client's routes name where the same server answers
//! WebTransport, and the dial races the two.
//!
//! - The WebSocket URL names a port nothing listens on, so a session that works at all was
//!   carried by WebTransport: registration, an echo, and a later login that dials again.
//! - The WebTransport route names a UDP port nothing listens on, so the WebSocket started at
//!   the head start carries the session instead.
//!
//! - Through the edge: a WebSocket-only server behind a `WebEdge`, the client's WebSocket URL
//!   closed, so the session crosses WebTransport to the edge and the WebSocket behind it.
//!
//! Control: routes that name no WebTransport route fail the first test, as the WebSocket port is
//! closed.

#[cfg(all(test, feature = "localhost-testing"))]
mod tests {
    use crate::common::{NodeState, ReconnectionTestKernel};
    use citadel_io::tokio;
    use citadel_io::{WebSocketEndpoint, WebTransportEndpoint};
    use citadel_sdk::prefabs::server::client_connect_listener::ClientConnectListenerKernel;
    use citadel_sdk::prelude::*;
    use citadel_sdk::test_common::{server_test_node, server_test_node_with_websocket};
    use futures::StreamExt;
    use std::net::{SocketAddr, TcpListener, UdpSocket};
    use std::sync::Arc;
    use std::time::Duration;
    use uuid::Uuid;

    /// Test values: a keep-alive well inside the idle timeout; a head start short enough that the
    /// fallback test does not wait the product's seconds.
    const TIMINGS: WebTransportTimings = WebTransportTimings {
        keep_alive: Duration::from_secs(1),
        max_idle: Duration::from_secs(10),
    };
    const HEAD_START: Duration = Duration::from_millis(500);

    fn free_udp_port() -> u16 {
        UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    fn closed_tcp_port() -> u16 {
        TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    fn webtransport_listen(port: u16) -> WebTransportListen {
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
        WebTransportListen {
            addr: SocketAddr::from(([127, 0, 0, 1], port)),
            certificate_chain_der: vec![cert.cert.der().to_vec()],
            private_key_pkcs8_der: cert.signing_key.serialize_der(),
            timings: TIMINGS,
        }
    }

    fn routes_to(port: Option<u16>) -> WebTransportRoutes {
        WebTransportRoutes::new(
            move |_websocket: &WebSocketEndpoint| {
                let port = port?;
                WebTransportEndpoint::parse(&format!("https://127.0.0.1:{port}/acme")).ok()
            },
            HEAD_START,
            TIMINGS,
        )
    }

    fn echo_server() -> impl NetKernel<StackedRatchet> + 'static {
        ClientConnectListenerKernel::<_, _, StackedRatchet>::new(
            |mut connection: CitadelClientServerConnection<StackedRatchet>| async move {
                let (mut tx, mut rx) = connection.take_channel().unwrap().split();
                while let Some(msg) = rx.next().await {
                    tx.send(msg).await?;
                }
                Ok(())
            },
        )
    }

    async fn echo_once(conn: &mut CitadelClientServerConnection<StackedRatchet>, text: &str) {
        let (mut tx, mut rx) = conn.take_channel().expect("channel").split();
        tx.send(SecBuffer::from(text.as_bytes()))
            .await
            .expect("send");
        let echoed = rx.next().await.expect("echo");
        assert_eq!(echoed.as_ref(), text.as_bytes());
    }

    /// Registers to `endpoint`, echoes, signs out, signs in again and echoes once more.
    async fn session_over(
        server: NodeFuture<'static, impl NetKernel<StackedRatchet> + 'static>,
        endpoint: WebSocketEndpoint,
        routes: WebTransportRoutes,
    ) -> Result<(), NetworkError> {
        let username = format!("wt_{}", &Uuid::new_v4().to_string()[..8]);
        let password = "password123";
        let client_kernel = ReconnectionTestKernel::new(
            Arc::new(NodeState::default()),
            move |remote: NodeRemote<StackedRatchet>, _state: Arc<NodeState>| async move {
                let registered = remote
                    .register_to_endpoint(
                        endpoint,
                        username.as_str(),
                        username.as_str(),
                        password,
                        citadel_sdk::prelude::default_session_security_settings(),
                        None,
                        CertVerification::SelfSignedAccepted,
                    )
                    .await?;
                let mut last = None;
                for text in ["first", "after signing in again"] {
                    if let Some(previous) = last.take() {
                        let previous: CitadelClientServerConnection<StackedRatchet> = previous;
                        previous.disconnect().await?;
                    }
                    let mut conn = remote
                        .connect_with_defaults(
                            AuthenticationRequest::credentialed(username.clone(), password),
                            CertVerification::SelfSignedAccepted,
                        )
                        .await?;
                    assert_eq!(conn.cid, registered.cid);
                    echo_once(&mut conn, text).await;
                    last = Some(conn);
                }
                last.expect("two sessions ran").shutdown_kernel().await
            },
        );
        let client = citadel_sdk::test_common::node_builder()
            .with_link_manager(LinkManagerMode::Legacy)
            .with_stun_servers(citadel_sdk::test_common::LOCALHOST_STUN_SERVERS)
            .with_direct_path(citadel_sdk::prelude::DirectPathPolicy::CONSERVATIVE)
            .with_max_security_level(citadel_sdk::test_common::localhost_max_security_level())
            .with_backend(BackendType::InMemory)
            .with_insecure_skip_cert_verification()
            .with_webtransport_routes(routes)
            .build(client_kernel)
            .unwrap();
        let task = async move {
            tokio::select! {
                res = server => Err(NetworkError::msg(format!("server ended: {:?}", res.map(|_| ())))),
                res = client => res.map(|_| ()),
            }
        };
        citadel_io::time::runnable_timeout(Duration::from_secs(60), task)
            .await
            .expect("timed out")
    }

    #[citadel_io::tokio::test(flavor = "multi_thread")]
    async fn a_session_rides_the_webtransport_route_when_the_websocket_is_closed() {
        citadel_logging::setup_log();
        let wt_port = free_udp_port();
        let (server, _tcp) = server_test_node(echo_server(), |builder| {
            let _ = builder
                .with_backend(BackendType::InMemory)
                .with_webtransport_listener(webtransport_listen(wt_port));
        });
        let closed = closed_tcp_port();
        let endpoint = WebSocketEndpoint::parse(&format!("ws://127.0.0.1:{closed}/acme")).unwrap();
        session_over(server, endpoint, routes_to(Some(wt_port)))
            .await
            .expect("the WebTransport route carried the session");
    }

    #[citadel_io::tokio::test(flavor = "multi_thread")]
    async fn the_websocket_carries_the_session_when_the_webtransport_route_is_silent() {
        citadel_logging::setup_log();
        let ((server, _tcp), ws_addr) = server_test_node_with_websocket(echo_server(), |builder| {
            let _ = builder.with_backend(BackendType::InMemory);
        });
        let endpoint =
            WebSocketEndpoint::parse(&format!("ws://127.0.0.1:{}/acme", ws_addr.port())).unwrap();
        session_over(server, endpoint, routes_to(Some(free_udp_port())))
            .await
            .expect("the WebSocket carried the session after the head start");
    }

    #[citadel_io::tokio::test(flavor = "multi_thread")]
    async fn a_session_crosses_the_edge_to_a_websocket_only_server() {
        citadel_logging::setup_log();
        let ((server, _tcp), ws_addr) = server_test_node_with_websocket(echo_server(), |builder| {
            let _ = builder.with_backend(BackendType::InMemory);
        });
        let behind =
            WebSocketEndpoint::parse(&format!("ws://127.0.0.1:{}/acme", ws_addr.port())).unwrap();
        let edge = WebEdge {
            listen: webtransport_listen(0),
            upstream: Arc::new(move |_authority: &str| Some(behind.clone())),
            max_sessions: 4,
            upstream_client: NativeClientConfig::accepting_any_certificate(),
            upstream_verification: CertVerification::SelfSignedAccepted,
        }
        .bind()
        .unwrap();
        let edge_port = edge.local_addr().unwrap().port();
        let _edge = tokio::spawn(edge.run());
        let closed = closed_tcp_port();
        let endpoint = WebSocketEndpoint::parse(&format!("ws://127.0.0.1:{closed}/acme")).unwrap();
        session_over(server, endpoint, routes_to(Some(edge_port)))
            .await
            .expect("the session crossed the edge");
    }
}
