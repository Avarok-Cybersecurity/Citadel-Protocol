use super::*;
use crate::udp_traversal::turn_relay::TurnServerCredential;
use citadel_io::tokio;
use std::time::Instant;

/// A TURN server on a UDP port with nothing on it: refused at once.
fn refused_relay() -> RelaySource {
    let port = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let url = format!("turn:127.0.0.1:{port}?transport=udp");
    RelaySource {
        servers: vec![TurnServerCredential::new(&url, "user", "secret", None).unwrap()],
        tls: Arc::new(crate::quic::secure::client_config(
            rustls::RootCertStore::empty(),
        )),
    }
}

fn stun() -> StunServers {
    StunServers::new(["127.0.0.1:9", "127.0.0.1:10", "127.0.0.1:11"]).unwrap()
}

#[tokio::test]
async fn relay_only_with_no_relay_to_be_had_fails_at_once() {
    let started = Instant::now();
    assert!(gather(RtcReach::RelayOnly(refused_relay())).await.is_err());
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn no_address_and_no_relay_fails_with_the_relays_reason() {
    let reach = RtcReach::Any {
        local_ips: Vec::new(),
        stun_servers: stun(),
        relay: Some(refused_relay()),
    };
    let err = gather(reach).await.err().expect("nothing to offer");
    assert!(
        !err.to_string().contains("no address to offer"),
        "the relay's own failure is reported: {err}"
    );
}

#[tokio::test]
async fn an_address_this_device_does_not_have_is_not_listened_on() {
    // TEST-NET-3 (RFC 5737): never assigned to an interface, so the bind fails.
    let reach = RtcReach::Any {
        local_ips: vec![IpAddr::from([203, 0, 113, 7])],
        stun_servers: stun(),
        relay: None,
    };
    let err = gather(reach).await.err().expect("nothing to offer");
    assert_eq!(err.kind(), io::ErrorKind::AddrNotAvailable, "{err:?}");
}

#[tokio::test]
async fn nothing_to_offer_without_addresses_or_a_relay() {
    let reach = RtcReach::Any {
        local_ips: Vec::new(),
        stun_servers: stun(),
        relay: None,
    };
    let err = gather(reach).await.err().expect("nothing to offer");
    assert!(err.to_string().contains("no address to offer"), "{err}");
}
