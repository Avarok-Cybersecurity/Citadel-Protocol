#![cfg(not(target_family = "wasm"))]
//! A managed C2S session outlives its link. The link is cut mid-way through a run of messages;
//! the client dials a fresh path and reattaches the session the server held for it. The same
//! session carries on: the channel opened before the cut still echoes, and the ratchet keeps
//! counting up from where it was rather than starting again, as a new login's would.

#[cfg(all(test, feature = "localhost-testing"))]
mod tests {
    use crate::common::link_kill::KillableProxy;
    use citadel_io::tokio;
    use citadel_sdk::prelude::*;
    use citadel_sdk::test_common::{managed, server_info_reactive, ManualClock};
    use futures::StreamExt;
    use std::time::Duration;
    use uuid::Uuid;

    const MESSAGES: u32 = 20;
    const CUT_AFTER: u32 = 10;

    /// The C2S ratchet's version after a rekey that went through (one that met another in flight
    /// is asked again).
    async fn rekeyed(
        conn: &CitadelClientServerConnection<StackedRatchet>,
    ) -> Result<u32, NetworkError> {
        loop {
            if let Some(version) = conn.rekey().await? {
                return Ok(version);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    #[citadel_io::tokio::test(flavor = "multi_thread")]
    async fn a_cut_link_is_swapped_under_the_live_session_and_its_ratchet() {
        citadel_logging::setup_log();
        // Clocks nobody moves: no grace, heal backoff or seal deadline can end the test's steps.
        let (server, server_addr) = server_info_reactive::<_, _, StackedRatchet>(
            |mut connection| async move {
                let (mut tx, mut rx) = connection.take_channel().unwrap().split();
                while let Some(msg) = rx.next().await {
                    tx.send(msg).await?;
                }
                Ok(())
            },
            |builder| {
                let _ = builder.with_link_manager(managed(ManualClock::new()));
            },
        );
        let proxy = KillableProxy::start(server_addr).await;
        let username = format!("swap_{}", &Uuid::new_v4().to_string()[..8]);
        let cutter = proxy.clone();

        let client_kernel = citadel_sdk::prefabs::client::single_connection::SingleClientServerConnectionKernel::new(
            citadel_sdk::prefabs::client::ServerConnectionSettingsBuilder::<StackedRatchet, _>::credentialed_registration(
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
                let mut before_cut = 0;
                let mut links_before_cut = 0;
                for n in 1..=MESSAGES {
                    if n == CUT_AFTER + 1 {
                        before_cut = rekeyed(&conn).await?;
                        links_before_cut = cutter.count();
                        cutter.cut();
                        // Frames written into the dying stream before the client sees it end
                        // are not journaled on this route; wait for the reattach dial so
                        // what follows is queued behind the swap, not written into the old link.
                        cutter.accepted(links_before_cut + 1).await;
                    }
                    let msg = format!("message {n}");
                    tx.send(SecBuffer::from(msg.as_bytes())).await?;
                    let echo = tokio::time::timeout(Duration::from_secs(20), rx.next()).await;
                    let echo = echo.unwrap_or_else(|_| panic!("no echo for message {n}"));
                    assert_eq!(echo.expect("the channel ended").as_ref(), msg.as_bytes());
                }
                let after_swap = rekeyed(&conn).await?;
                assert!(
                    after_swap > before_cut,
                    "the ratchet restarted ({before_cut} then {after_swap}): a new session, not a swap"
                );
                // One dial since the cut, the reattach: no fresh login replaced the session.
                assert_eq!(cutter.count(), links_before_cut + 1);
                conn.shutdown_kernel().await
            },
        );

        let client = citadel_sdk::test_common::node_builder()
            .with_link_manager(managed(ManualClock::new()))
            .with_stun_servers(citadel_sdk::test_common::LOCALHOST_STUN_SERVERS)
            .with_direct_path(citadel_sdk::prelude::DirectPathPolicy::CONSERVATIVE)
            .with_max_security_level(citadel_sdk::test_common::localhost_max_security_level())
            .build(client_kernel)
            .unwrap();

        let task = async move {
            tokio::select! {
                res = server => Err(NetworkError::msg(format!("the server ended first: {:?}", res.map(|_| ())))),
                res = client => res.map(|_| ()),
            }
        };
        let result = citadel_io::time::runnable_timeout(Duration::from_secs(120), task)
            .await
            .expect("the test timed out");
        assert!(result.is_ok(), "{result:?}");
    }
}
