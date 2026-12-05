#![cfg(not(target_family = "wasm"))]
//! A client's link can die just after it signs in, with the acknowledgement of its login still on
//! the way (`do_connect::SUCCESS_ACK`, the frame the server waits for before it tells its
//! application of the session). The client heals the link and its session carries on: the
//! server's application must be told of the session then, or it never serves the client, which
//! goes on sending into a session nobody reads. The proxy loses that one frame on purpose, so the
//! login's end is lost every run, not only when a slow machine happens to cut the link in time.

#[cfg(all(test, feature = "localhost-testing"))]
mod tests {
    use crate::common::link_kill::KillableProxy;
    use citadel_io::tokio;
    use citadel_io::tokio::sync::mpsc::unbounded_channel;
    use citadel_sdk::prefabs::client::single_connection::SingleClientServerConnectionKernel;
    use citadel_sdk::prefabs::client::ServerConnectionSettingsBuilder;
    use citadel_sdk::prelude::*;
    use citadel_sdk::test_common::{
        localhost_link_policy, managed, server_info_reactive, ManualClock,
    };
    use futures::StreamExt;
    use std::time::Duration;
    use uuid::Uuid;

    /// The header of the client's acknowledgement of its login: `DO_CONNECT`, `SUCCESS_ACK`.
    const SUCCESS_ACK: (u8, u8) = (1, 5);

    /// Bounds each wait on a loaded runner. Without a fix nothing arrives at all, at any speed:
    /// the bound only turns that into a failure instead of a hang.
    const PATIENCE: Duration = Duration::from_secs(60);

    #[citadel_io::tokio::test(flavor = "multi_thread")]
    async fn the_servers_application_is_told_of_a_session_whose_login_ack_was_lost() {
        citadel_logging::setup_log();
        let (told_tx, mut told) = unbounded_channel();
        let (server, server_addr) = server_info_reactive::<_, _, StackedRatchet>(
            move |mut connection| {
                let told = told_tx.clone();
                async move {
                    told.send(()).expect("the test stopped listening");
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
        let proxy = KillableProxy::start(server_addr).await;
        proxy.withhold.arm(SUCCESS_ACK.0, SUCCESS_ACK.1);
        let username = format!("ack_{}", &Uuid::new_v4().to_string()[..8]);
        let proxy_c = proxy.clone();
        let client_kernel = SingleClientServerConnectionKernel::new(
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
                tokio::time::timeout(PATIENCE, proxy_c.withhold.withheld())
                    .await
                    .expect("the client never sent its login's acknowledgement");
                let links = proxy_c.count();
                proxy_c.cut();
                // The heal's dial: the old stream, and everything written to it, is gone.
                proxy_c.accepted(links + 1).await;
                tokio::time::timeout(PATIENCE, told.recv())
                    .await
                    .expect("the server's application was never told of the session")
                    .expect("the server's handler is gone");
                tx.send(SecBuffer::from(&b"after the heal"[..])).await?;
                let echo = tokio::time::timeout(PATIENCE, rx.next())
                    .await
                    .expect("no echo after the heal")
                    .expect("the channel ended");
                assert_eq!(echo.as_ref(), b"after the heal");
                conn.shutdown_kernel().await
            },
        );
        let client = citadel_sdk::test_common::node_builder()
            .with_link_manager(LinkManagerMode::Managed(
                ManagedLinks::new(ManualClock::new(), localhost_link_policy()).unwrap(),
            ))
            .with_stun_servers(citadel_sdk::test_common::LOCALHOST_STUN_SERVERS)
            .with_direct_path(citadel_sdk::prelude::DirectPathPolicy::CONSERVATIVE)
            .with_max_security_level(citadel_sdk::test_common::localhost_max_security_level())
            .build(client_kernel)
            .unwrap();
        let task = async move {
            tokio::select! {
                res = server => panic!("the server ended first: {:?}", res.map(|_| ())),
                res = client => res.map(|_| ()),
            }
        };
        let result = citadel_io::time::runnable_timeout(PATIENCE * 3, task)
            .await
            .expect("the test timed out");
        assert!(result.is_ok(), "{result:?}");
    }
}
