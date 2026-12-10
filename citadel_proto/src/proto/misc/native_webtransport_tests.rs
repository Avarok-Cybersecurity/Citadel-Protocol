//! The native WebTransport paths the stream suite does not reach: what an accepted stream
//! reports about itself, the identities a listener refuses, a dial that hears nothing, and a
//! client whose routes name no WebTransport for the server it dials.

use super::native_io::{NativeClientConfig, NativeIO};
use super::net::{GenericNetworkListener, GenericNetworkStream};
use super::stream_conformance::Connect;
use super::stream_conformance_tests::{
    accept_one, run, webtransport_listen, webtransport_listener, webtransport_listener_at,
    TEST_TIMINGS,
};
use citadel_io::tokio::net::TcpListener;
use citadel_io::{
    CertVerification, ProtocolIO, WebSocketEndpoint, WebTransportEndpoint, WebTransportRoutes,
};
use std::io::ErrorKind;
use std::time::Duration;

#[test]
fn an_accepted_webtransport_stream_reports_its_peer_and_names_its_transport() {
    run(async {
        let mut wt = webtransport_listener();
        let server_addr = wt.listener.local_addr().unwrap();
        let (client, server) = wt.connect().await;
        let peer = client.peer_addr().unwrap();
        assert_eq!(
            (peer.ip().to_canonical(), peer.port()),
            (server_addr.ip(), server_addr.port())
        );
        assert_eq!(
            server.peer_addr().unwrap().port(),
            client.local_addr().unwrap().port()
        );
        assert_eq!(format!("{client:?}"), "WebTransport");
    });
}

#[test]
fn a_dial_to_an_ipv4_server_is_made_from_an_ipv4_socket() {
    run(async {
        let mut wt = webtransport_listener();
        assert!(wt.listener.local_addr().unwrap().is_ipv4());
        let (client, _server) = wt.connect().await;
        // macOS gives a dual-stack socket a port without asking whether an IPv4 socket holds it,
        // and that IPv4 socket then receives every reply the server sends: the dial hears
        // nothing. An IPv4 socket is only ever given a port no other IPv4 socket holds.
        let local = client.local_addr().unwrap();
        assert!(local.is_ipv4(), "the dial's socket is {local}");
    });
}

#[test]
fn a_dial_to_an_ipv6_server_is_made_from_an_ipv6_socket() {
    run(async {
        let Ok(mut wt) = webtransport_listener_at("[::1]:0".parse().unwrap(), "[::1]") else {
            eprintln!("skipped: this host cannot bind the IPv6 loopback [::1]");
            return;
        };
        let (client, _server) = wt.connect().await;
        let local = client.local_addr().unwrap();
        assert!(local.is_ipv6(), "the dial's socket is {local}");
    });
}

#[test]
fn a_dial_by_name_reaches_the_address_its_socket_was_bound_for() {
    run(async {
        let first = citadel_io::tokio::net::lookup_host(("localhost", 0))
            .await
            .unwrap()
            .next()
            .expect("localhost resolves");
        let mut wt = webtransport_listener_at(first, "localhost").unwrap();
        // Dialled by name, the session goes to the address the name resolved to first, from a
        // socket of that address's family.
        let (client, server) = wt.connect().await;
        assert_eq!(client.peer_addr().unwrap().ip(), first.ip());
        assert_eq!(client.local_addr().unwrap().is_ipv4(), first.is_ipv4());
        assert_eq!(
            server.peer_addr().unwrap().port(),
            client.local_addr().unwrap().port()
        );
    });
}

#[test]
fn a_listener_is_refused_without_a_certificate_or_with_one_that_is_not_der() {
    run(async {
        let mut none = webtransport_listen();
        none.certificate_chain_der.clear();
        let mut garbage = webtransport_listen();
        garbage.certificate_chain_der = vec![b"not a certificate".to_vec()];
        for (listen, says) in [(none, "needs a certificate"), (garbage, "certificate")] {
            let refused = GenericNetworkListener::new_webtransport(listen)
                .err()
                .expect("a listener without a usable certificate must be refused");
            assert!(refused.to_string().contains(says), "{refused}");
        }
    });
}

#[test]
fn a_webtransport_dial_that_hears_nothing_times_out() {
    run(async {
        // A UDP port that is bound, so nothing refuses the packets, and never answers them.
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = silent.local_addr().unwrap().port();
        let route = WebTransportEndpoint::parse(&format!("https://127.0.0.1:{port}/")).unwrap();
        let client_config = NativeClientConfig::accepting_any_certificate();
        let dial = super::native_wt_connect::c2s_connect_webtransport(
            Some(Duration::from_millis(300)),
            &route,
            &client_config,
            CertVerification::SelfSignedAccepted,
            TEST_TIMINGS,
        );
        let err = dial.await.expect_err("nothing answered");
        assert_eq!(err.kind(), ErrorKind::TimedOut, "{err}");
        assert!(err.to_string().contains(&route.to_string()), "{err}");
    });
}

#[test]
fn routes_that_name_no_webtransport_for_a_server_dial_its_websocket() {
    run(async {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = tcp.local_addr().unwrap().port();
        let mut listener = GenericNetworkListener::new_websocket(tcp).unwrap();
        let endpoint = WebSocketEndpoint::parse(&format!("ws://127.0.0.1:{port}/")).unwrap();
        let routes = WebTransportRoutes::new(|_| None, Duration::from_secs(600), TEST_TIMINGS);
        let config = NativeIO::with_webtransport_routes(
            NativeClientConfig::accepting_any_certificate(),
            routes,
        )
        .unwrap();
        let dial = super::native_wt_connect::c2s_connect_web(
            &config,
            &endpoint,
            CertVerification::SelfSignedAccepted,
        );
        let both = async { citadel_io::tokio::join!(dial, accept_one(&mut listener)) };
        let (client, _server) = citadel_io::tokio::time::timeout(Duration::from_secs(10), both)
            .await
            .expect("the WebSocket dial did not reach the listener");
        assert!(matches!(
            client.unwrap(),
            GenericNetworkStream::WebSocket(..)
        ));
    });
}

#[test]
fn accept_on_a_closed_endpoint_ends_instead_of_panicking() {
    run(async {
        let quic = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let endpoint = super::native_wt_endpoint::ServerEndpoint::from_quic(quic.clone());
        quic.close(0u32.into(), b"shutting down");
        let next = citadel_io::tokio::time::timeout(Duration::from_secs(5), endpoint.accept())
            .await
            .expect("accept did not notice the endpoint closed");
        assert!(next.is_none(), "a closed endpoint offered a session");
    });
}
