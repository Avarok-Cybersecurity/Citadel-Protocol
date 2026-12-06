//! The edge relays a WebTransport session's bytes to the WebSocket of the server its authority
//! names, and to nothing else.
//!
//! Controls: an `upstream` that maps nothing fails the stream suite; one that maps every
//! authority fails the refusal test.

use super::native_io::NativeClientConfig;
use super::net::{GenericNetworkListener, GenericNetworkStream};
use super::stream_conformance::{full_suite, Connect};
use super::stream_conformance_tests::{accept_one, run, webtransport_listen, TEST_TIMINGS};
use super::web_edge::{admit, WebEdge};
use citadel_io::tokio::net::TcpListener;
use citadel_io::tokio::sync::Semaphore;
use citadel_io::{CertVerification, WebSocketEndpoint, WebTransportEndpoint};
use std::io::ErrorKind;
use std::sync::Arc;

/// A WebSocket-only server's listener and an edge in front of it that relays `relayed` only.
async fn edge_before_websocket(relayed: &'static str) -> (GenericNetworkListener, u16) {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_port = tcp.local_addr().unwrap().port();
    let listener = GenericNetworkListener::new_websocket(tcp).unwrap();
    let upstream = WebSocketEndpoint::parse(&format!("ws://127.0.0.1:{ws_port}/acme")).unwrap();
    let edge = WebEdge {
        listen: webtransport_listen(),
        upstream: Arc::new(move |authority: &str| {
            let host = authority
                .rsplit_once(':')
                .map_or(authority, |(host, _)| host);
            (host == relayed).then(|| upstream.clone())
        }),
        max_sessions: 8,
        upstream_client: NativeClientConfig::accepting_any_certificate(),
        upstream_verification: CertVerification::SelfSignedAccepted,
    }
    .bind()
    .unwrap();
    let edge_port = edge.local_addr().unwrap().port();
    citadel_io::tokio::spawn(edge.run());
    (listener, edge_port)
}

async fn dial_edge(host: &str, port: u16) -> std::io::Result<GenericNetworkStream> {
    let route = WebTransportEndpoint::parse(&format!("https://{host}:{port}/acme")).unwrap();
    super::native_wt_connect::c2s_connect_webtransport(
        None,
        &route,
        &NativeClientConfig::accepting_any_certificate(),
        CertVerification::SelfSignedAccepted,
        TEST_TIMINGS,
    )
    .await
}

struct ThroughEdge {
    server: GenericNetworkListener,
    edge_port: u16,
}

impl Connect for ThroughEdge {
    type Client = GenericNetworkStream;
    type Server = GenericNetworkStream;
    async fn connect(&mut self) -> (GenericNetworkStream, GenericNetworkStream) {
        let client = dial_edge("127.0.0.1", self.edge_port).await.expect("dial");
        // The edge dials the upstream once the session's stream opens; a first byte opens it.
        let server = accept_one(&mut self.server).await;
        (client, server)
    }
}

#[test]
fn webtransport_through_the_edge_to_a_websocket_server_passes_the_stream_suite() {
    run(async {
        let (server, edge_port) = edge_before_websocket("127.0.0.1").await;
        full_suite(&mut ThroughEdge { server, edge_port }).await;
    });
}

#[test]
fn the_edge_refuses_an_authority_it_does_not_relay() {
    run(async {
        let (_server, edge_port) = edge_before_websocket("acme.example").await;
        let refused = dial_edge("127.0.0.1", edge_port).await;
        assert!(
            refused.is_err(),
            "the edge relayed an authority it was not given"
        );
    });
}

/// Edge settings relaying `acme.example` only, at most `max_sessions` at once.
fn acme_only(max_sessions: usize) -> WebEdge {
    let upstream = WebSocketEndpoint::parse("wss://acme.work.example/").unwrap();
    WebEdge {
        listen: webtransport_listen(),
        upstream: Arc::new(move |authority: &str| {
            (authority == "acme.example").then(|| upstream.clone())
        }),
        max_sessions,
        upstream_client: NativeClientConfig::accepting_any_certificate(),
        upstream_verification: CertVerification::SelfSignedAccepted,
    }
}

#[test]
fn admission_relays_a_mapped_authority_to_its_upstream_and_holds_a_session() {
    let settings = acme_only(1);
    let sessions = Arc::new(Semaphore::new(settings.max_sessions));
    let (upstream, held) = admit(&settings, "acme.example", sessions.clone()).unwrap();
    assert_eq!(upstream.as_str(), "wss://acme.work.example/");
    assert_eq!(sessions.available_permits(), 0);
    drop(held);
    assert_eq!(
        sessions.available_permits(),
        1,
        "an ended session frees its place"
    );
}

#[test]
fn admission_refuses_an_unmapped_authority_without_taking_a_session() {
    let settings = acme_only(1);
    let sessions = Arc::new(Semaphore::new(settings.max_sessions));
    let refused = admit(&settings, "evil.example", sessions.clone()).unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::PermissionDenied);
    assert!(refused.to_string().contains("evil.example"), "{refused}");
    assert_eq!(sessions.available_permits(), 1);
}

#[test]
fn admission_refuses_one_session_more_than_the_limit() {
    let settings = acme_only(1);
    let sessions = Arc::new(Semaphore::new(settings.max_sessions));
    let _first = admit(&settings, "acme.example", sessions.clone()).unwrap();
    let refused = admit(&settings, "acme.example", sessions).unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::QuotaExceeded);
}
