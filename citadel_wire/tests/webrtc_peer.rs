//! Two native peer connections, meeting over loopback.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use citadel_io::tokio;
use citadel_wire::stun_servers::StunServers;
use citadel_wire::udp_traversal::webrtc::{RtcChannel, RtcLink, RtcPeer, RtcPeerSpec, RtcReach};
use citadel_wire::udp_traversal::webrtc_types::{RtcChannelKind, RtcRoute};

const STEP: Duration = Duration::from_secs(20);

async fn within<T>(what: &str, future: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(STEP, future)
        .await
        .unwrap_or_else(|_| panic!("{what} took longer than {STEP:?}"))
}

/// Loopback ports nothing listens on: the peers here need no public address.
fn no_stun() -> StunServers {
    StunServers::new(["127.0.0.1:9", "127.0.0.1:10", "127.0.0.1:11"].map(String::from)).unwrap()
}

fn spec(unreliable: bool) -> RtcPeerSpec {
    RtcPeerSpec {
        unreliable,
        reach: RtcReach::Any {
            local_ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            stun_servers: no_stun(),
            relay: None,
        },
    }
}

async fn met(unreliable: bool) -> (RtcLink, RtcLink) {
    let mut alice = RtcPeer::open(spec(unreliable)).await.unwrap();
    let bob = RtcPeer::open(spec(unreliable)).await.unwrap();
    let offer = alice.create_offer().unwrap();
    let (answer, bob) = bob.accept_offer(&offer, &[]).unwrap();
    (alice.apply_answer(&answer, &[]).unwrap(), bob)
}

async fn both(kind: RtcChannelKind, a: &mut RtcLink, b: &mut RtcLink) -> (RtcChannel, RtcChannel) {
    let (a, b) = within("opening", async {
        tokio::join!(a.open_channel(kind), b.open_channel(kind))
    })
    .await;
    (a.unwrap(), b.unwrap())
}

#[tokio::test]
async fn the_reliable_channel_carries_every_byte_in_order_both_ways() {
    let (mut a, mut b) = met(false).await;
    let (alice, bob) = both(RtcChannelKind::Reliable, &mut a, &mut b).await;
    let pump = |from: RtcChannel, to: RtcChannel| async move {
        let (messages, sender) = (400u32, from.sender.clone());
        let sending = tokio::spawn(async move {
            for n in 0..messages {
                let mut message = vec![0u8; 16 * 1024];
                message[..4].copy_from_slice(&n.to_be_bytes());
                sender.send(message).await.unwrap();
            }
        });
        let mut to = to;
        for n in 0..messages {
            let got = within("a message", to.messages.recv()).await.unwrap();
            assert_eq!(got.len(), 16 * 1024);
            assert_eq!(got[..4], n.to_be_bytes(), "out of order");
        }
        sending.await.unwrap();
        (from, to)
    };
    let (alice, bob) = pump(alice, bob).await;
    pump(bob, alice).await;
    assert_eq!(a.route(), Some(RtcRoute::Direct));
    assert_eq!(b.route(), Some(RtcRoute::Direct));
}

#[tokio::test]
async fn datagrams_pass_both_ways_beside_the_reliable_channel() {
    let (mut a, mut b) = met(true).await;
    let _reliable = both(RtcChannelKind::Reliable, &mut a, &mut b).await;
    let (mut alice, mut bob) = both(RtcChannelKind::Unreliable, &mut a, &mut b).await;
    alice.sender.try_send(b"to bob".to_vec()).unwrap();
    bob.sender.try_send(b"to alice".to_vec()).unwrap();
    assert_eq!(
        within("a datagram", bob.messages.recv()).await.unwrap(),
        b"to bob"
    );
    assert_eq!(
        within("a datagram", alice.messages.recv()).await.unwrap(),
        b"to alice"
    );
}

#[tokio::test]
async fn each_end_names_the_certificates_the_other_does() {
    let (a, b) = met(false).await;
    assert_eq!(a.fingerprints().local, b.fingerprints().remote);
    assert_eq!(a.fingerprints().remote, b.fingerprints().local);
    assert_ne!(a.fingerprints().local, a.fingerprints().remote);
}

#[tokio::test]
async fn dropping_the_channel_ends_it_at_the_other_peer_after_all_it_sent() {
    let (mut a, mut b) = met(false).await;
    let (alice, mut bob) = both(RtcChannelKind::Reliable, &mut a, &mut b).await;
    for n in 0..100u8 {
        alice.sender.send(vec![n; 16 * 1024]).await.unwrap();
    }
    drop(alice);
    for n in 0..100u8 {
        let got = within("what was sent first", bob.messages.recv()).await;
        assert_eq!(got.unwrap(), vec![n; 16 * 1024]);
    }
    assert!(within("the end", bob.messages.recv()).await.is_none());
}

#[tokio::test]
async fn a_channel_the_peers_did_not_agree_on_is_refused() {
    let (mut a, _b) = met(false).await;
    assert!(a.open_channel(RtcChannelKind::Unreliable).await.is_err());
}
