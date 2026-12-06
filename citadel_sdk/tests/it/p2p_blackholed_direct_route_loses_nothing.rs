//! A direct route that goes silent loses no message and delivers none twice.
//!
//! The direct path is blackholed under a live connection: both ends of its UDP socket are
//! replaced (`kill_udp_socket`), so the route stays attached while nothing it carries arrives.
//! Each peer then sends messages into it. The route must be demoted to the server relay once its
//! liveness check times out (natively, the P2P QUIC keep-alive and idle timeout the node's
//! `DirectPathPolicy` sets, here far shorter than QUIC's default), and the messages the dead route swallowed must be re-sent over the
//! relay (the direct journal): every one arrives, in order, exactly once.
#![cfg(not(target_family = "wasm"))]

#[cfg(all(test, feature = "localhost-testing", unix))]
mod tests {
    use crate::group::{register_connect_and_befriend, Events, GroupTestKernel};
    use crate::relay_pair::pair::kill_udp_socket;
    use citadel_io::tokio;
    use citadel_sdk::prefabs::server::empty::EmptyKernel;
    use citadel_sdk::prelude::*;
    use citadel_sdk::test_common::{server_test_node, wait_for_peers, TestBarrier};
    use futures::StreamExt;
    use std::time::Duration;

    type UdpOffer = Option<tokio::sync::oneshot::Receiver<UdpChannel<StackedRatchet>>>;

    /// Messages each peer sends into the blackhole.
    const SWALLOWED: usize = 5;
    /// Both peers' direct-path policy: a keep-alive each second, the route given up after 4 s
    /// of silence. Well inside QUIC's own 30 s idle default, so a demotion within
    /// [`DEMOTION`] is the configured policy at work, not the transport's default.
    const POLICY: DirectPathPolicy = DirectPathPolicy {
        probe_interval: Duration::from_secs(1),
        probe_timeout: Duration::from_secs(4),
        ack_timeout: Duration::from_secs(4),
    };
    /// The policy's timeout plus slack for the fall-back; below QUIC's 30 s idle default.
    const DEMOTION: Duration = Duration::from_secs(15);
    /// Test bound for a message over the relay.
    const DELIVERY: Duration = Duration::from_secs(30);
    /// How long nothing more may arrive once every message has: a duplicate would by then.
    const QUIET: Duration = Duration::from_secs(3);

    async fn accept_next(
        events: &mut Events,
        remote: &NodeRemote<StackedRatchet>,
    ) -> (PeerChannel<StackedRatchet>, UdpOffer) {
        while let Some(event) = events.recv().await {
            match event {
                NodeResult::PeerEvent(PeerEvent {
                    event:
                        signal @ PeerSignal::PostConnect {
                            invitee_response: None,
                            ..
                        },
                    ..
                }) => {
                    responses::peer_connect(signal, true, remote, None)
                        .await
                        .expect("accept sent");
                }
                NodeResult::PeerChannelCreated(created) => {
                    return (*created.channel, created.udp_rx_opt);
                }
                _ => {}
            }
        }
        panic!("event stream ended before the channel")
    }

    fn text(message: &SecBuffer) -> String {
        String::from_utf8(message.as_ref().to_vec()).expect("utf-8")
    }

    /// Blackholes the direct route (the `killer` does it for both ends, which share this
    /// process), sends into it, and requires every message of the peer exactly once, in order.
    async fn send_into_the_blackhole(
        killer: bool,
        me: &str,
        peer: &str,
        mut channel: PeerChannel<StackedRatchet>,
        offer: UdpOffer,
    ) {
        let cell = channel.p2p_path_cell();
        assert_eq!(cell.ensure_direct().await.unwrap(), P2pPath::Direct);
        let udp = offer.expect("UDP enabled").await.expect("a UDP channel");
        let (udp_tx, _udp_rx) = udp.split();
        let mut changes = channel.path_changes();
        let _restored = channel.take_restored_udp();
        let (mut tx, mut rx) = channel.split();

        tx.send(SecBuffer::from(format!("{me} direct").into_bytes()))
            .await
            .expect("send over the direct route");
        let first = tokio::time::timeout(DELIVERY, rx.next())
            .await
            .expect("direct")
            .unwrap();
        assert_eq!(text(&first), format!("{peer} direct"));

        wait_for_peers().await;
        if killer {
            assert!(kill_udp_socket(udp_tx.local_addr()) > 0);
            assert!(kill_udp_socket(udp_tx.remote_addr()) > 0);
        }
        wait_for_peers().await;
        assert_eq!(
            cell.get(),
            P2pPath::Direct,
            "still attached: the route went silent, not closed"
        );
        for i in 0..SWALLOWED {
            tx.send(SecBuffer::from(
                format!("{me} into the blackhole {i}").into_bytes(),
            ))
            .await
            .expect("send into the blackhole");
        }

        tokio::time::timeout(
            DEMOTION,
            changes.wait_for(|s| s.path == P2pPath::ServerRelay),
        )
        .await
        .expect("the silent route was not demoted within the policy's timeout")
        .expect("the connection closed instead of falling back");
        tx.send(SecBuffer::from(format!("{me} over the relay").into_bytes()))
            .await
            .expect("send over the relay");

        let mut expected: Vec<String> = (0..SWALLOWED)
            .map(|i| format!("{peer} into the blackhole {i}"))
            .collect();
        expected.push(format!("{peer} over the relay"));
        for want in &expected {
            let got = tokio::time::timeout(DELIVERY, rx.next())
                .await
                .unwrap_or_else(|_| panic!("{me}: lost \"{want}\""))
                .expect("the channel ended");
            assert_eq!(&text(&got), want, "{me}: out of order or duplicated");
        }
        if let Ok(Some(extra)) = tokio::time::timeout(QUIET, rx.next()).await {
            panic!("{me}: \"{}\" arrived twice", text(&extra));
        }
        wait_for_peers().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn every_message_sent_into_a_blackholed_direct_route_arrives_once() {
        citadel_logging::setup_log();
        TestBarrier::setup(2);
        let (server, addr) = server_test_node(EmptyKernel::<StackedRatchet>::default(), |_| {});
        let tag = uuid::Uuid::new_v4().to_string()[..8].to_string();
        let (dialer, acceptor) = (format!("bhd_{tag}"), format!("bha_{tag}"));

        let (me, peer) = (dialer.clone(), acceptor.clone());
        let dialer_node = GroupTestKernel::new(move |remote, _events: Events| async move {
            let conn = register_connect_and_befriend(&remote, addr, &me, &peer).await?;
            let mut ok = conn
                .find_target(conn.cid, peer.clone())
                .await?
                .connect_to_peer_custom(
                    citadel_sdk::prelude::default_session_security_settings(),
                    UdpMode::Enabled,
                    None,
                )
                .await?;
            let offer = ok.udp_channel_rx.take();
            send_into_the_blackhole(true, &me, &peer, ok.channel, offer).await;
            conn.shutdown_kernel().await
        });
        let (me, peer) = (acceptor, dialer);
        let acceptor_node = GroupTestKernel::new(move |remote, mut events: Events| async move {
            let conn = register_connect_and_befriend(&remote, addr, &me, &peer).await?;
            let (channel, offer) = accept_next(&mut events, &remote).await;
            send_into_the_blackhole(false, &me, &peer, channel, offer).await;
            conn.shutdown_kernel().await
        });

        let clients = futures::future::try_join(
            citadel_sdk::test_common::node_builder()
                .with_link_manager(LinkManagerMode::Legacy)
                .with_stun_servers(citadel_sdk::test_common::LOCALHOST_STUN_SERVERS)
                .with_direct_path(citadel_sdk::prelude::DirectPathPolicy::CONSERVATIVE)
                .with_max_security_level(citadel_sdk::test_common::localhost_max_security_level())
                .with_direct_path(POLICY)
                .build(dialer_node)
                .unwrap(),
            citadel_sdk::test_common::node_builder()
                .with_link_manager(LinkManagerMode::Legacy)
                .with_stun_servers(citadel_sdk::test_common::LOCALHOST_STUN_SERVERS)
                .with_direct_path(citadel_sdk::prelude::DirectPathPolicy::CONSERVATIVE)
                .with_max_security_level(citadel_sdk::test_common::localhost_max_security_level())
                .with_direct_path(POLICY)
                .build(acceptor_node)
                .unwrap(),
        );
        let outcome = citadel_io::time::runnable_timeout(Duration::from_secs(240), async move {
            tokio::select! {
                res = server => Err(NetworkError::msg(format!("server ended: {:?}", res.map(|_| ())))),
                res = clients => res.map(|_| ()),
            }
        })
        .await
        .expect("test timed out");
        outcome.expect("both peers kept the connection, and every message arrived once");
    }
}
