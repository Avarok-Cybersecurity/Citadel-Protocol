//! A peer that opens its direct path over WebRTC only, as a browser does, with a native one: the
//! path carries the pair's messages and datagrams, a file keeps to the server relay, and moving
//! between the relay and the path loses, repeats and reorders nothing.
//!
//! Two native nodes stand in for the browser and the native node: what a browser adds is its own
//! ICE, which the peer connection's own tests and the browser suites cover.
#![cfg(not(target_family = "wasm"))]

#[cfg(all(test, feature = "localhost-testing", unix))]
mod tests {
    use crate::relay_pair::pair::*;
    use citadel_io::tokio;
    use citadel_sdk::prelude::*;
    use citadel_sdk::remote_ext::results::PeerConnectSuccess;
    use citadel_sdk::test_common::{localhost_link_policy, server_info, wait_for_peers};
    use citadel_wire::udp_traversal::webrtc::local_ips;
    use futures::StreamExt;
    use rstest::rstest;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    const FILE: &str = "../resources/TheBridge.pdf";
    /// Bounds a hang; nothing here asserts a latency.
    const STEP: Duration = Duration::from_secs(60);

    fn managed() -> LinkManagerMode {
        let clock = Arc::new(RuntimeClock::new());
        LinkManagerMode::Managed(ManagedLinks::new(clock, localhost_link_policy()).unwrap())
    }

    /// Runs `peer` on a WebRTC-only node (index 0) and one with every transport, whose link mode
    /// is `native_mode`.
    async fn run(udp: UdpMode, native_mode: fn() -> LinkManagerMode, peer: Peer) {
        run_with(udp, DirectTransports::ALL, native_mode, peer).await
    }

    async fn run_with(
        udp: UdpMode,
        native: DirectTransports,
        native_mode: fn() -> LinkManagerMode,
        peer: Peer,
    ) {
        let configure = |me: usize, builder: &mut DefaultNodeBuilder| {
            let _ = match me {
                0 => builder
                    .with_link_manager(LinkManagerMode::Legacy)
                    .with_direct_transports(DirectTransports::WEBRTC),
                _ => builder
                    .with_link_manager(native_mode())
                    .with_direct_transports(native),
            };
        };
        let server = server_info::<StackedRatchet>();
        run_pair_built(server, None, udp, peer, Arc::new(|_, _| {}), configure).await
    }

    #[rstest]
    #[case::legacy(|| LinkManagerMode::Legacy, DirectTransports::ALL)]
    #[case::managed(managed, DirectTransports::ALL)]
    #[case::two_browsers(|| LinkManagerMode::Legacy, DirectTransports::WEBRTC)]
    #[tokio::test(flavor = "multi_thread")]
    async fn messages_and_datagrams_take_the_path_and_only_two_browsers_files_do(
        #[case] peer_mode: fn() -> LinkManagerMode,
        #[case] peer_transports: DirectTransports,
    ) {
        let files_take_it = peer_transports == DirectTransports::WEBRTC;
        let peer: Peer = Arc::new(move |me, mut conn: PeerConnectSuccess<StackedRatchet>| {
            Box::pin(async move {
                let cell = conn.channel.p2p_path_cell();
                assert_eq!(cell.ensure_direct().await.unwrap(), P2pPath::Direct);
                let udp = conn.udp_channel_rx.take().expect("UDP enabled");
                let udp = tokio::time::timeout(STEP, udp).await.unwrap().unwrap();
                wait_for_peers().await;

                let (udp_tx, mut udp_rx) = udp.split();
                // A datagram may be shed; one of a hundred arrives.
                let datagrams = async {
                    for seq in 0..100 {
                        udp_tx.unbounded_send(&data(seq)[..]).unwrap();
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                };
                let heard = async {
                    let first = tokio::time::timeout(STEP, udp_rx.next()).await;
                    assert_eq!(first.unwrap().unwrap().as_ref().len(), data(0).len());
                };
                tokio::join!(datagrams, heard);

                let before = cell.bytes();
                let size = std::fs::metadata(FILE).unwrap().len();
                if me == 0 {
                    let sent = conn.remote.send_file_with_custom_opts(
                        FILE,
                        32 * 1024,
                        TransferType::FileTransfer,
                    );
                    tokio::time::timeout(STEP, sent).await.unwrap().unwrap();
                } else {
                    let mut offers = conn.get_incoming_file_transfer_handle().unwrap();
                    let offer = tokio::time::timeout(STEP, offers.recv()).await;
                    let _ = offer.unwrap().unwrap().receive_file().await.unwrap();
                }
                wait_for_peers().await;
                let after = cell.bytes();
                let carried = after.direct.tx + after.direct.rx;
                let carried = carried - before.direct.tx - before.direct.rx;
                assert!(
                    if files_take_it { carried >= size } else { carried < size / 4 },
                    "peer {me}: the path carried {carried} of a file of {size}: {before:?} -> {after:?}"
                );
                assert_eq!(cell.get(), P2pPath::Direct);
                wait_for_peers().await;
            })
        });
        run_with(UdpMode::Enabled, peer_transports, peer_mode, peer).await;
    }

    /// Both peers send throughout: over the relay while the path is opened, over the path, into
    /// it after it goes silent, over the relay again, and over the path that replaces it.
    #[tokio::test(flavor = "multi_thread")]
    async fn moving_between_relay_and_path_loses_repeats_and_reorders_no_message() {
        let peer: Peer = Arc::new(|me, conn: PeerConnectSuccess<StackedRatchet>| {
            Box::pin(async move {
                let cell = conn.channel.p2p_path_cell();
                let mut changes = conn.channel.path_changes();
                let (mut tx, mut rx) = conn.channel.split();
                let done = AtomicBool::new(false);
                let sending = async {
                    let mut seq = 0;
                    while !done.load(Ordering::SeqCst) {
                        tx.send(data(seq)).await.unwrap();
                        seq += 1;
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    tx.send(end(seq)).await.unwrap();
                };
                let moving = async {
                    assert_eq!(cell.get(), P2pPath::ServerRelay, "peer {me} starts relayed");
                    for killed in [true, false] {
                        let direct = changes.wait_for(|s| s.path == P2pPath::Direct);
                        let _ = tokio::time::timeout(STEP, direct).await.unwrap().unwrap();
                        wait_for_peers().await;
                        let sent = cell.bytes().direct.tx;
                        tokio::time::sleep(Duration::from_millis(500)).await;
                        assert!(cell.bytes().direct.tx > sent, "peer {me} sends on the path");
                        wait_for_peers().await;
                        if killed {
                            if me == 0 {
                                let cut: usize =
                                    local_ips().await.into_iter().map(kill_udp_sockets_at).sum();
                                assert!(cut >= 2, "each peer listens: {cut}");
                            }
                            let relayed = changes.wait_for(|s| s.path == P2pPath::ServerRelay);
                            let _ = tokio::time::timeout(STEP, relayed).await.unwrap().unwrap();
                        }
                    }
                    done.store(true, Ordering::SeqCst);
                };
                let (_, _, received) = tokio::join!(sending, moving, receive_in_order(&mut rx, me));
                assert!(received > 500, "peer {me} received {received}");
                wait_for_peers().await;
                drop((tx, rx));
            })
        });
        run(UdpMode::Disabled, || LinkManagerMode::Legacy, peer).await;
    }

    /// The peers have no transport in common, so there is no path to open: they say so at once,
    /// and the relay carries them.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_pair_without_a_common_transport_stays_on_the_relay() {
        let peer: Peer = Arc::new(|me, conn: PeerConnectSuccess<StackedRatchet>| {
            Box::pin(async move {
                let direct = tokio::time::timeout(STEP, conn.channel.ensure_direct()).await;
                assert!(direct.expect("the campaign never ended").is_err());
                let (mut tx, mut rx) = conn.channel.split();
                tx.send(end(0)).await.unwrap();
                assert_eq!(receive_in_order(&mut rx, me).await, 0);
                wait_for_peers().await;
            })
        });
        let legacy = || LinkManagerMode::Legacy;
        run_with(UdpMode::Disabled, DirectTransports::QUIC, legacy, peer).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_peer_that_disconnects_on_the_path_ends_the_connection() {
        let peer: Peer = Arc::new(|me, conn: PeerConnectSuccess<StackedRatchet>| {
            Box::pin(async move {
                assert_eq!(conn.channel.ensure_direct().await.unwrap(), P2pPath::Direct);
                wait_for_peers().await;
                let (_tx, mut rx) = conn.channel.split();
                if me == 0 {
                    conn.remote.disconnect().await.unwrap();
                } else {
                    let ended = tokio::time::timeout(STEP, rx.next()).await;
                    assert!(ended.expect("the channel stayed open").is_none());
                }
                wait_for_peers().await;
            })
        });
        run(UdpMode::Disabled, || LinkManagerMode::Legacy, peer).await;
    }
}
