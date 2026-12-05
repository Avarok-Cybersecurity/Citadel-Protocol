#![cfg(not(target_family = "wasm"))]
//! A path can die without either end hearing it end (a network change, sleep): the session's
//! stream stays open and the keep-alive takes many minutes to notice. A connection supervisor that
//! has seen its probes time out asks the SDK to heal the path (`repath_session`), and a managed
//! client heals it as it heals a cut one: over a new path, keeping the session, instead of
//! abandoning it and signing in afresh. A legacy client has no heal, and says so.

#[cfg(all(test, feature = "localhost-testing"))]
mod tests {
    use crate::common::half_open::SeveringProxy;
    use crate::common::heal_steps::Observed;
    use citadel_io::tokio;
    use citadel_io::tokio::sync::mpsc::unbounded_channel;
    use citadel_io::tokio::sync::Notify;
    use citadel_sdk::prefabs::client::single_connection::SingleClientServerConnectionKernel;
    use citadel_sdk::prefabs::client::ServerConnectionSettingsBuilder;
    use citadel_sdk::prelude::*;
    use citadel_sdk::test_common::{managed, server_info_reactive, ManualClock};
    use futures::StreamExt;
    use std::sync::Arc;
    use std::time::Duration;
    use uuid::Uuid;

    /// Bounds each wait on a loaded runner; nothing here waits on a timer of its own.
    const PATIENCE: Duration = Duration::from_secs(30);

    /// Signs in through a proxy, kills the path silently, asks for a repath, and returns what
    /// the SDK answered and the heal steps that followed.
    async fn repath(client_mode: LinkManagerMode) -> (bool, Vec<String>) {
        citadel_logging::setup_log();
        let told = Arc::new(Notify::new());
        let server_told = told.clone();
        let (server, server_addr) = server_info_reactive::<_, _, StackedRatchet>(
            move |mut connection| {
                let told = server_told.clone();
                async move {
                    told.notify_one();
                    let (mut tx, mut rx) = connection.take_channel().unwrap().split();
                    while let Some(msg) = rx.next().await {
                        tx.send(msg).await?;
                    }
                    Ok(())
                }
            },
            |builder| {
                let _ = builder.with_link_manager(managed(ManualClock::new()));
            },
        );
        let proxy = SeveringProxy::start(server_addr).await;
        let username = format!("repath_{}", &Uuid::new_v4().to_string()[..8]);
        let (steps_tx, mut steps) = unbounded_channel();
        let (seen_tx, mut seen_rx) = unbounded_channel();
        let inner = SingleClientServerConnectionKernel::new(
            ServerConnectionSettingsBuilder::<StackedRatchet, _>::credentialed_registration(
                proxy.addr,
                username.as_str(),
                username.as_str(),
                "password123",
                CertVerification::SelfSignedAccepted,
            )
            .with_udp_mode(UdpMode::Disabled)
            .build()
            .unwrap(),
            move |mut conn| async move {
                let (mut tx, mut rx) = conn.take_channel().unwrap().split();
                tokio::time::timeout(PATIENCE, told.notified())
                    .await
                    .expect("the server's application never had the session");
                // Stalled while quiet: what a path loses in flight when it dies is
                // `a_session_survives_its_link_being_cut`'s subject, not this one's.
                proxy.stall();
                let probe = conn.remote.probe_server(conn.cid, Duration::from_secs(2));
                assert!(
                    matches!(probe.await, ServerProbeOutcome::Timeout),
                    "the stalled path still answers"
                );
                let healing = conn.remote.repath_session(conn.cid).await?;
                let mut seen = Vec::new();
                if healing {
                    let step: LinkHealEvent = tokio::time::timeout(PATIENCE, steps.recv())
                        .await
                        .expect("the path was never healed")
                        .expect("the kernel is gone");
                    seen.push(format!("{}: {:?}", step.attempt, step.step));
                    tx.send(SecBuffer::from(&b"after"[..])).await?;
                    let after = tokio::time::timeout(PATIENCE, rx.next())
                        .await
                        .expect("no echo after the heal");
                    assert_eq!(after.expect("the channel ended").as_ref(), b"after");
                }
                seen_tx.send((healing, seen)).expect("the test stopped");
                conn.shutdown_kernel().await
            },
        );
        let client = citadel_sdk::test_common::node_builder()
            .with_direct_path(citadel_sdk::prelude::DirectPathPolicy::CONSERVATIVE)
            .with_link_manager(client_mode)
            .with_stun_servers(citadel_sdk::test_common::LOCALHOST_STUN_SERVERS)
            .with_max_security_level(citadel_sdk::test_common::localhost_max_security_level())
            .build(Observed {
                inner,
                steps: steps_tx,
            })
            .unwrap();
        let task = async move {
            tokio::select! {
                res = server => panic!("the server ended first: {:?}", res.map(|_| ())),
                res = client => res.map(|_| ()),
            }
        };
        let result = citadel_io::time::runnable_timeout(PATIENCE * 4, task)
            .await
            .expect("the test timed out");
        assert!(result.is_ok(), "{result:?}");
        seen_rx
            .recv()
            .await
            .expect("the client handler never finished")
    }

    #[citadel_io::tokio::test(flavor = "multi_thread")]
    async fn a_managed_client_heals_a_silently_dead_path_when_asked() {
        let (healing, seen) = repath(managed(ManualClock::new())).await;
        assert!(healing, "a managed client said it would not heal");
        assert_eq!(seen, vec!["1: Reattached".to_string()]);
    }

    #[citadel_io::tokio::test(flavor = "multi_thread")]
    async fn a_legacy_client_says_it_has_no_heal() {
        let (healing, seen) = repath(LinkManagerMode::Legacy).await;
        assert!(!healing, "a legacy client claimed to heal");
        assert!(seen.is_empty());
    }
}
