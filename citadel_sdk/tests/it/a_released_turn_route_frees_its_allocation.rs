//! `PathControl::release` gives a TURN route's allocation back to the relay while the connection
//! lives on: both peers move to the server relay, neither campaign takes a new allocation by
//! itself (nor when the other asks for its UDP channel back), messages still cross, and `upgrade`
//! brings the route back. A session nobody signs out
//! of used to hold its allocation, refreshed, for as long as it lived.
//!
//! Needs `turnserver` on PATH, like `turn_relay_p2p`, and is ignored by default:
//! `cargo nextest run -p citadel_sdk --features localhost-testing --test it
//! -E 'test(/a_released_turn_route/)' --run-ignored all`.
#![cfg(not(target_family = "wasm"))]

#[cfg(all(test, feature = "localhost-testing"))]
mod tests {
    use crate::coturn::{Coturn, PASSWORD, USER};
    use crate::relay_pair::pair::*;
    use citadel_io::tokio;
    use citadel_sdk::prelude::*;
    use citadel_sdk::remote_ext::results::PeerConnectSuccess;
    use citadel_sdk::test_common::{server_info, wait_for_peers};
    use futures::StreamExt;
    use rstest::rstest;
    use std::sync::Arc;
    use std::time::Duration;

    /// Longer than the campaign's first backoff, so a retry it should not make would have begun.
    const NO_RETRY_WITHIN: Duration = Duration::from_secs(6);
    /// A hang guard for parking after the release, not a latency assertion.
    const PARK_WITHIN: Duration = Duration::from_secs(30);

    async fn exchange(
        tx: &mut PeerChannelSendHalf<StackedRatchet>,
        rx: &mut PeerChannelRecvHalf<StackedRatchet>,
        me: usize,
        round: &str,
    ) {
        tx.send(format!("{round} from {me}").into_bytes())
            .await
            .unwrap();
        let got = tokio::time::timeout(Duration::from_secs(20), rx.next())
            .await
            .unwrap_or_else(|_| panic!("peer {me}: no {round} message"))
            .expect("channel closed");
        assert_eq!(got.as_ref(), format!("{round} from {}", 1 - me).as_bytes());
    }

    fn legacy() -> LinkManagerMode {
        LinkManagerMode::Legacy
    }

    fn production() -> LinkManagerMode {
        LinkManagerMode::production().unwrap()
    }

    /// Both link modes (the legacy campaign, and the managed link the agent runs), and a WebRTC
    /// route (peer 0 opens only WebRTC, as a browser does; such a pair runs the campaign).
    #[rstest]
    #[case::legacy(legacy, legacy, DirectTransports::ALL)]
    #[case::managed(production, production, DirectTransports::ALL)]
    #[case::webrtc(legacy, production, DirectTransports::WEBRTC)]
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs turnserver on PATH"]
    async fn a_released_turn_route_frees_its_allocation_and_stays_released(
        #[case] first_mode: fn() -> LinkManagerMode,
        #[case] mode: fn() -> LinkManagerMode,
        #[case] first_transports: DirectTransports,
    ) {
        let coturn = Coturn::start(Duration::from_secs(600));
        let relay = TurnRelayConfig::new(
            vec![TurnServerCredential::new(&coturn.url("udp"), USER, PASSWORD, None).unwrap()],
            TurnPolicy::RelayOnly,
        );
        let configure = move |me: usize, builder: &mut DefaultNodeBuilder| {
            let _ = match me {
                0 => builder
                    .with_link_manager(first_mode())
                    .with_direct_transports(first_transports),
                _ => builder.with_link_manager(mode()),
            };
        };
        run_pair_built(
            server_info::<StackedRatchet>(),
            Some(relay),
            UdpMode::Enabled,
            Arc::new(|me, conn: PeerConnectSuccess<StackedRatchet>| {
                Box::pin(async move {
                    let cell = conn.channel.p2p_path_cell();
                    assert_eq!(cell.ensure_direct().await.unwrap(), P2pPath::Turn);
                    let control = conn.channel.path_control();
                    let mut changes = conn.channel.path_changes();
                    let (mut tx, mut rx) = conn.channel.split();
                    wait_for_peers().await;
                    assert!(
                        !all_turn_allocations_released(Duration::from_millis(200)).await,
                        "peer {me}: the route holds an allocation"
                    );
                    wait_for_peers().await;
                    if me == 0 {
                        assert!(control.release(), "the route was on TURN");
                    }
                    changes
                        .wait_for(|s| s.path == P2pPath::ServerRelay)
                        .await
                        .expect("cell gone");
                    if me == 1 {
                        // As an application keeping UDP for its next call does on a fall-back.
                        control.restore_udp_on_retry();
                    }
                    // Bounds a retry that should not run (it would hold `upgrading`, or attach).
                    tokio::time::timeout(
                        PARK_WITHIN,
                        changes.wait_for(|s| s.path == P2pPath::ServerRelay && !s.upgrading),
                    )
                    .await
                    .unwrap_or_else(|_| panic!("peer {me}: retried after the release"))
                    .expect("cell gone");
                    assert!(
                        all_turn_allocations_released(TURN_RELEASE_TIMEOUT * 2).await,
                        "peer {me}: an allocation outlived the release"
                    );
                    exchange(&mut tx, &mut rx, me, "relayed").await;
                    tokio::time::sleep(NO_RETRY_WITHIN).await;
                    assert!(
                        all_turn_allocations_released(Duration::ZERO).await,
                        "peer {me}: a new allocation was taken while released"
                    );
                    let status = cell.status();
                    assert_eq!(status.path, P2pPath::ServerRelay, "peer {me}: re-upgraded");
                    assert!(!status.upgrading, "peer {me}: retrying");
                    wait_for_peers().await;
                    if me == 1 {
                        control.upgrade(true).expect("the campaign is parked");
                    }
                    changes
                        .wait_for(|s| s.path == P2pPath::Turn)
                        .await
                        .expect("cell gone");
                    exchange(&mut tx, &mut rx, me, "back on TURN").await;
                    wait_for_peers().await;
                })
            }),
            Arc::new(|_, _| {}),
            configure,
        )
        .await;
    }
}
