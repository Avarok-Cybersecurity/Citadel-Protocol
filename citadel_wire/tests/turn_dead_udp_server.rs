//! TURN servers that cannot be reached over UDP must not hold up the ones that can be reached
//! another way: a network that drops UDP answers nothing at all, and a port with nothing on it is
//! refused by the operating system.
#![cfg(not(target_family = "wasm"))]

mod common;

use citadel_io::tokio;
use citadel_wire::udp_traversal::turn_relay::{
    allocate_first, TransportOrder, TurnAllocation, TurnServerCredential, TurnTransport,
};
use common::coturn::{Coturn, PASSWORD, USER};
use std::net::UdpSocket;
use std::time::{Duration, Instant};

fn server(url: &str) -> TurnServerCredential {
    TurnServerCredential::new(url, USER, PASSWORD, None).unwrap()
}

fn udp_server_at(socket: &UdpSocket) -> TurnServerCredential {
    let port = socket.local_addr().unwrap().port();
    server(&format!("turn:127.0.0.1:{port}?transport=udp"))
}

fn bound() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").unwrap()
}

#[tokio::test]
async fn a_refused_server_is_given_up_at_once() {
    let refused = udp_server_at(&bound());
    let started = Instant::now();
    TurnAllocation::allocate(&refused, None).await.unwrap_err();
    let cost = started.elapsed();
    assert!(
        cost < Duration::from_secs(2),
        "a refused TURN server held the attempt {cost:?}"
    );
}

#[tokio::test]
async fn refused_servers_are_all_given_up_at_once() {
    let refused = [udp_server_at(&bound()), udp_server_at(&bound())];
    let refs: Vec<_> = refused.iter().collect();
    let started = Instant::now();
    allocate_first(&refs, None, TransportOrder::UdpFirst)
        .await
        .unwrap_err();
    let cost = started.elapsed();
    assert!(
        cost < Duration::from_secs(2),
        "two refused TURN servers held the attempt {cost:?}"
    );
}

#[tokio::test]
async fn no_server_at_all_is_an_error_at_once() {
    let err = allocate_first(&[], None, TransportOrder::UdpFirst)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
}

#[tokio::test]
#[ignore = "needs coturn (turnserver) on PATH"]
async fn silent_udp_servers_do_not_keep_a_peer_from_the_stream_relay() {
    citadel_logging::setup_log();
    let coturn = Coturn::start(Duration::from_secs(600));
    let silent = [bound(), bound()];
    for transport in ["tcp", "tls"] {
        let servers = [
            udp_server_at(&silent[0]),
            udp_server_at(&silent[1]),
            server(&coturn.url(transport)),
        ];
        let started = Instant::now();
        let refs: Vec<_> = servers.iter().collect();
        let tls = Some(coturn.tls_config());
        let allocation = allocate_first(&refs, tls, TransportOrder::UdpFirst)
            .await
            .unwrap_or_else(|e| panic!("over {transport}: {e}"));
        assert_ne!(allocation.transport(), TurnTransport::Udp);
        let cost = started.elapsed();
        assert!(
            cost < Duration::from_secs(5),
            "{transport} relay after {cost:?}"
        );
    }
}
