#![cfg(not(target_family = "wasm"))]
//! A managed client healing its cut C2S link tells its kernel each step (`NodeResult::LinkHeal`):
//! every attempt that failed, why, and how long until the next; then how the heal ended. The
//! proxy closes every dial while it refuses, so attempts fail for real; the client's clock is
//! moved by exactly the wait each failure reported, so the next attempt runs only when that
//! report said it would.

#[cfg(all(test, feature = "localhost-testing"))]
mod tests {
    use crate::common::heal_steps::Observed;
    use crate::common::link_kill::KillableProxy;
    use citadel_io::tokio;
    use citadel_io::tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver};
    use citadel_io::tokio::sync::Notify;
    use citadel_sdk::prefabs::client::single_connection::SingleClientServerConnectionKernel;
    use citadel_sdk::prefabs::client::ServerConnectionSettingsBuilder;
    use citadel_sdk::prelude::*;
    use citadel_sdk::test_common::{localhost_link_policy, server_info_reactive, ManualClock};
    use futures::StreamExt;
    use std::sync::Arc;
    use std::time::Duration;
    use uuid::Uuid;

    #[derive(Clone, Copy, PartialEq)]
    enum Script {
        /// Two attempts refused by the network, then the dial goes through.
        RetryThenReattach,
        /// Every attempt refused, under a cap of two.
        GiveUpAtTheCap,
        /// One attempt refused; meanwhile the server's grace ends, and it refuses the next.
        RefusedOnceTheServerLetGo,
    }

    fn label(event: &LinkHealEvent) -> String {
        let step = match &event.step {
            HealStep::Failed {
                reason,
                next_retry_in,
                ..
            } => format!("failed({reason:?}, next {next_retry_in:?})"),
            other => format!("{other:?}"),
        };
        format!("{}: {step}", event.attempt)
    }

    /// Cuts a live session's link and plays `script` against the heal; returns its steps.
    async fn heal(script: Script) -> Vec<String> {
        citadel_logging::setup_log();
        let server_clock = ManualClock::new();
        let client_clock = ManualClock::new();
        // `server_told`: the cut lands on a login both ends concluded (one whose end was lost is
        // `a_reattach_completes_a_login_whose_ack_was_lost`).
        let (server_ended, server_told) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        let (ended, told) = (server_ended.clone(), server_told.clone());
        let server_links = citadel_sdk::test_common::managed(server_clock.clone());
        let (server, server_addr) = server_info_reactive::<_, _, StackedRatchet>(
            move |mut connection| {
                let (ended, told) = (ended.clone(), told.clone());
                async move {
                    told.notify_one();
                    let (mut tx, mut rx) = connection.take_channel().unwrap().split();
                    while let Some(msg) = rx.next().await {
                        tx.send(msg).await?;
                    }
                    ended.notify_one();
                    Ok(())
                }
            },
            |builder| {
                let _ = builder.with_link_manager(server_links);
            },
        );
        let proxy = KillableProxy::start(server_addr).await;
        let username = format!("heal_{}", &Uuid::new_v4().to_string()[..8]);
        let (steps_tx, mut steps) = unbounded_channel();
        let mut policy = localhost_link_policy();
        if script == Script::GiveUpAtTheCap {
            policy.heal.max_attempts = Some(2);
        }
        let grace = policy.reattach_grace;
        let (proxy_c, clock_c) = (proxy.clone(), client_clock.clone());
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
                let told = tokio::time::timeout(Duration::from_secs(30), server_told.notified());
                told.await
                    .expect("the server's application never had the session");
                proxy_c.refuse(true);
                proxy_c.cut();
                let seen = play(
                    script,
                    &mut steps,
                    &proxy_c,
                    &clock_c,
                    &server_clock,
                    grace,
                    &server_ended,
                )
                .await;
                if script == Script::RetryThenReattach {
                    tx.send(SecBuffer::from(&b"after the heal"[..])).await?;
                    let echo = tokio::time::timeout(Duration::from_secs(20), rx.next()).await;
                    let echo = echo
                        .expect("no echo after the heal")
                        .expect("the channel ended");
                    assert_eq!(echo.as_ref(), b"after the heal");
                }
                seen_tx.send(seen).expect("the test stopped listening");
                conn.shutdown_kernel().await
            },
        );
        let client = citadel_sdk::test_common::node_builder()
            .with_link_manager(LinkManagerMode::Managed(
                ManagedLinks::new(client_clock, policy).unwrap(),
            ))
            .with_stun_servers(citadel_sdk::test_common::LOCALHOST_STUN_SERVERS)
            .with_direct_path(citadel_sdk::prelude::DirectPathPolicy::CONSERVATIVE)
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
        let result = citadel_io::time::runnable_timeout(Duration::from_secs(120), task)
            .await
            .expect("the test timed out");
        assert!(result.is_ok(), "{result:?}");
        seen_rx
            .recv()
            .await
            .expect("the client handler never finished")
    }

    /// Answers each failed attempt as `script` says, until the heal ends.
    #[allow(clippy::too_many_arguments)]
    async fn play(
        script: Script,
        steps: &mut UnboundedReceiver<LinkHealEvent>,
        proxy: &KillableProxy,
        client_clock: &ManualClock,
        server_clock: &ManualClock,
        grace: Duration,
        server_ended: &Notify,
    ) -> Vec<String> {
        let mut seen = Vec::new();
        loop {
            let event = tokio::time::timeout(Duration::from_secs(30), steps.recv())
                .await
                .unwrap_or_else(|_| panic!("no heal step after {seen:?}"))
                .expect("the kernel is gone");
            seen.push(label(&event));
            let wait = match event.step {
                HealStep::Failed {
                    next_retry_in: Some(wait),
                    ..
                } => wait,
                // The last attempt failed: how the heal ended comes next.
                HealStep::Failed { .. } => continue,
                _ => return seen,
            };
            match script {
                Script::RetryThenReattach if event.attempt == 2 => proxy.refuse(false),
                Script::RefusedOnceTheServerLetGo => {
                    server_lets_go(server_clock, grace, server_ended).await;
                    proxy.refuse(false);
                }
                _ => {}
            }
            client_clock.advance(wait);
        }
    }

    /// Moves the server's clock past the grace until the server's application ends.
    ///
    /// The server's grace starts when it notices the cut (it reads its clock then), and the
    /// client's first attempt can fail before that, since the proxy refuses it at once. A single
    /// advance made before the hold began is not crossed by the deadline set after it, and the
    /// server then held the session for ever (merge queue, job 148974841633). So the clock is
    /// moved again, a grace at a time, until the server has let the session go.
    async fn server_lets_go(server_clock: &ManualClock, grace: Duration, server_ended: &Notify) {
        let mut ended = std::pin::pin!(server_ended.notified());
        for _ in 0..150 {
            server_clock.advance(grace + Duration::from_secs(1));
            let wait = tokio::time::timeout(Duration::from_millis(200), ended.as_mut());
            if wait.await.is_ok() {
                return;
            }
        }
        panic!("the server never let the session go, however far its clock moved");
    }

    /// The proxy closes a refused dial before the session's path handshake ends: no path opened.
    fn failed(attempt: u32, next: Option<u64>) -> String {
        let next = next.map(Duration::from_secs);
        format!("{attempt}: failed(Unreachable, next {next:?})")
    }

    #[citadel_io::tokio::test(flavor = "multi_thread")]
    async fn failed_attempts_report_why_and_when_then_the_reattach() {
        assert_eq!(
            heal(Script::RetryThenReattach).await,
            vec![
                failed(1, Some(2)),
                failed(2, Some(4)),
                "3: Reattached".into()
            ]
        );
    }

    #[citadel_io::tokio::test(flavor = "multi_thread")]
    async fn the_last_attempt_says_none_follows_and_the_heal_gives_up() {
        assert_eq!(
            heal(Script::GiveUpAtTheCap).await,
            vec![failed(1, Some(2)), failed(2, None), "2: GaveUp".into()]
        );
    }

    #[citadel_io::tokio::test(flavor = "multi_thread")]
    async fn a_server_that_let_the_session_go_refuses_and_the_heal_falls_back() {
        assert_eq!(
            heal(Script::RefusedOnceTheServerLetGo).await,
            vec![failed(1, Some(2)), "2: Refused { reason: NotHeld }".into()]
        );
    }
}
