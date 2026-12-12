//! Native peer connections through a real coturn: relay-only on both sides, and on one.
//!
//! Needs coturn's `turnserver` on PATH (or `CITADEL_TURNSERVER_BIN`); ignored by default so CI
//! without coturn stays green. Run with `--run-ignored all`.

mod common;

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use citadel_io::tokio;
use citadel_wire::stun_servers::StunServers;
use citadel_wire::udp_traversal::turn_relay::TurnServerCredential;
use citadel_wire::udp_traversal::webrtc::{RelaySource, RtcLink, RtcPeer, RtcPeerSpec, RtcReach};
use citadel_wire::udp_traversal::webrtc_types::{RtcChannelKind, RtcRoute};
use common::coturn::{Coturn, PASSWORD, USER};
use rstest::rstest;

const STEP: Duration = Duration::from_secs(20);

fn relay(server: &Coturn, transport: &str) -> RelaySource {
    RelaySource {
        servers: vec![
            TurnServerCredential::new(&server.url(transport), USER, PASSWORD, None).unwrap(),
        ],
        tls: server.tls_config(),
    }
}

async fn open(reach: RtcReach) -> RtcPeer {
    let spec = RtcPeerSpec {
        unreliable: true,
        reach,
    };
    RtcPeer::open(spec).await.unwrap()
}

/// Carries a message and a datagram each way, and returns the routes.
async fn exchange(mut alice: RtcPeer, bob: RtcPeer) -> [Option<RtcRoute>; 2] {
    let offer = alice.create_offer().unwrap();
    let (answer, mut bob) = bob.accept_offer(&offer, &[]).unwrap();
    let mut alice = alice.apply_answer(&answer, &[]).unwrap();
    for kind in [RtcChannelKind::Reliable, RtcChannelKind::Unreliable] {
        let pass = async |a: &mut RtcLink, b: &mut RtcLink| {
            let (a, b) = tokio::join!(a.open_channel(kind), b.open_channel(kind));
            let (mut a, mut b) = (a.unwrap(), b.unwrap());
            a.sender.send(b"to bob".to_vec()).await.unwrap();
            b.sender.send(b"to alice".to_vec()).await.unwrap();
            assert_eq!(b.messages.recv().await.unwrap(), b"to bob");
            assert_eq!(a.messages.recv().await.unwrap(), b"to alice");
            (a, b)
        };
        let held = tokio::time::timeout(STEP, pass(&mut alice, &mut bob))
            .await
            .unwrap_or_else(|_| panic!("no {kind:?} exchange within {STEP:?}"));
        // The connection lives as long as its reliable channel.
        std::mem::forget(held);
    }
    [alice.route(), bob.route()]
}

#[rstest]
#[case("udp")]
#[case("tcp")]
#[case("tls")]
#[ignore = "needs coturn's turnserver"]
#[tokio::test]
async fn two_relay_only_peers_meet_and_neither_lists_its_own_address(#[case] transport: &str) {
    let server = Coturn::start(Duration::from_secs(600));
    let mut alice = open(RtcReach::RelayOnly(relay(&server, transport))).await;
    let bob = open(RtcReach::RelayOnly(relay(&server, transport))).await;
    let offer = alice.create_offer().unwrap();
    let listed: Vec<_> = offer.lines().filter(|l| l.contains("candidate:")).collect();
    assert!(!listed.is_empty(), "{offer}");
    assert!(listed.iter().all(|l| l.contains("typ relay")), "{listed:?}");
    let routes = exchange(alice, bob).await;
    assert_eq!(routes, [Some(RtcRoute::Relayed { both: true }); 2]);
}

#[ignore = "needs coturn's turnserver"]
#[tokio::test]
async fn one_relayed_peer_is_met_at_its_relay() {
    let server = Coturn::start(Duration::from_secs(600));
    let alice = open(RtcReach::RelayOnly(relay(&server, "udp"))).await;
    let bob = open(RtcReach::Any {
        local_ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        stun_servers: StunServers::new(
            ["127.0.0.1:9", "127.0.0.1:10", "127.0.0.1:11"].map(String::from),
        )
        .unwrap(),
        relay: None,
    })
    .await;
    let routes = exchange(alice, bob).await;
    assert_eq!(routes, [Some(RtcRoute::Relayed { both: false }); 2]);
}

#[ignore = "needs coturn's turnserver"]
#[tokio::test]
async fn a_relay_only_peer_whose_relay_refuses_it_does_not_open() {
    let server = Coturn::start(Duration::from_secs(600));
    let mut relay = relay(&server, "udp");
    relay.servers[0].credential = "wrong".into();
    let spec = RtcPeerSpec {
        unreliable: true,
        reach: RtcReach::RelayOnly(relay),
    };
    assert!(RtcPeer::open(spec).await.is_err());
}
