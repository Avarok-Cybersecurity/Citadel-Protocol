//! Two peers on one machine whose route probe finds nothing, as on a LAN-only or offline host, or
//! a runner whose default route drops for a moment: they still meet on a direct path, at the
//! addresses the machine's own interfaces hold.

use std::io;
use std::net::IpAddr;
use std::time::Duration;

use citadel_io::tokio;
use citadel_wire::stun_servers::StunServers;
use citadel_wire::udp_traversal::webrtc::{
    local_ips_from, AddressSource, InterfaceAddr, RtcPeer, RtcPeerSpec, RtcReach, SystemAddresses,
};
use citadel_wire::udp_traversal::webrtc_types::{RtcChannelKind, RtcRoute};

const STEP: Duration = Duration::from_secs(20);

/// This machine's interfaces, with a probe that never finds a route.
struct NoRoute;

impl AddressSource for NoRoute {
    async fn route(&self, _ipv6: bool) -> Option<IpAddr> {
        None
    }

    fn interfaces(&self) -> io::Result<Vec<InterfaceAddr>> {
        SystemAddresses.interfaces()
    }
}

/// Loopback ports nothing listens on: the peers here need no public address.
fn no_stun() -> StunServers {
    StunServers::new(["127.0.0.1:9", "127.0.0.1:10", "127.0.0.1:11"].map(String::from)).unwrap()
}

async fn spec() -> RtcPeerSpec {
    // Outside a localhost test: what a production node offers when it has no route.
    let local_ips = local_ips_from(&NoRoute, false).await;
    RtcPeerSpec {
        unreliable: false,
        reach: RtcReach::Any {
            local_ips,
            stun_servers: no_stun(),
            relay: None,
        },
    }
}

#[tokio::test]
async fn two_peers_without_a_route_meet_directly_at_their_interfaces() {
    let mut alice = RtcPeer::open(spec().await)
        .await
        .expect("alice offers an interface address");
    let bob = RtcPeer::open(spec().await)
        .await
        .expect("bob offers an interface address");
    let offer = alice.create_offer().unwrap();
    let (answer, mut b) = bob.accept_offer(&offer, &[]).unwrap();
    let mut a = alice.apply_answer(&answer, &[]).unwrap();

    let opening = async {
        tokio::join!(
            a.open_channel(RtcChannelKind::Reliable),
            b.open_channel(RtcChannelKind::Reliable)
        )
    };
    let (alice, bob) = tokio::time::timeout(STEP, opening).await.expect("opened");
    let (alice, mut bob) = (alice.unwrap(), bob.unwrap());
    alice.sender.send(b"over the LAN".to_vec()).await.unwrap();
    let got = tokio::time::timeout(STEP, bob.messages.recv())
        .await
        .expect("delivered");
    assert_eq!(got.as_deref(), Some(&b"over the LAN"[..]));
    assert_eq!(a.route(), Some(RtcRoute::Direct));
    assert_eq!(b.route(), Some(RtcRoute::Direct));
}
