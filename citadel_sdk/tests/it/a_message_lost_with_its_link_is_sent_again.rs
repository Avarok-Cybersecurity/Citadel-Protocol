#![cfg(not(target_family = "wasm"))]
//! A message can be on the wire when its link dies: written by the client, never read by the
//! server. The client heals the link and its session carries on; the message must arrive over the
//! new link, once, in its place, or the server's ordered channel waits for it forever and every
//! later message waits behind it. The same loss of a rekey's last frame leaves the two ends a
//! ratchet version apart. The proxy loses the message on purpose, so it is lost every run, not
//! only when a loaded machine happens to cut the link in time.

#[cfg(all(test, feature = "localhost-testing"))]
mod tests {
    use crate::common::link_kill::KillableProxy;
    use citadel_io::tokio;
    use citadel_sdk::prefabs::client::single_connection::SingleClientServerConnectionKernel;
    use citadel_sdk::prefabs::client::ServerConnectionSettingsBuilder;
    use citadel_sdk::prelude::*;
    use citadel_sdk::test_common::{
        localhost_link_policy, managed, server_info_reactive, ManualClock,
    };
    use futures::StreamExt;
    use std::time::Duration;
    use uuid::Uuid;

    /// A header no frame has (the disabled obfuscator's key packet is all `0xFF`). Armed from the
    /// start, so the client's link is read frame by frame and the real target can be armed later
    /// on the same link.
    const NO_FRAME: (u8, u8) = (0xEE, 0xEE);
    /// The header of a message: `GROUP_PACKET`, `GROUP_HEADER`.
    const GROUP_HEADER: (u8, u8) = (2, 0);

    /// Bounds each wait on a loaded runner. Without the re-send the message never arrives, at any
    /// speed: the bound only turns that into a failure instead of a hang.
    const PATIENCE: Duration = Duration::from_secs(60);

    #[citadel_io::tokio::test(flavor = "multi_thread")]
    async fn a_message_lost_with_its_link_arrives_once_over_the_healed_one() {
        citadel_logging::setup_log();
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
        proxy.withhold.arm(NO_FRAME.0, NO_FRAME.1);
        let username = format!("lost_{}", &Uuid::new_v4().to_string()[..8]);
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
                let mut echo_of = async |msg: &'static [u8]| {
                    let echo = tokio::time::timeout(PATIENCE, rx.next()).await;
                    let echo = echo.unwrap_or_else(|_| panic!("no echo of {msg:?}"));
                    assert_eq!(echo.expect("the channel ended").as_ref(), msg);
                };
                tx.send(SecBuffer::from(&b"before"[..])).await?;
                echo_of(b"before").await;

                proxy_c.withhold.arm(GROUP_HEADER.0, GROUP_HEADER.1);
                tx.send(SecBuffer::from(&b"lost"[..])).await?;
                tokio::time::timeout(PATIENCE, proxy_c.withhold.withheld())
                    .await
                    .expect("the client never sent its message");
                let links = proxy_c.count();
                proxy_c.cut();
                proxy_c.accepted(links + 1).await;
                echo_of(b"lost").await;

                // Exactly once: the next echo is the next message, not a second copy.
                tx.send(SecBuffer::from(&b"after"[..])).await?;
                echo_of(b"after").await;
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
