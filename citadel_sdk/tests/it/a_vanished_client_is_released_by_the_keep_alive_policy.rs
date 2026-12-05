#![cfg(not(target_family = "wasm"))]
//! A client that vanishes without its link closing (a phone that lost signal, a laptop that
//! slept) is released by the server within the server's keep-alive timeout, not after the
//! protocol's 45-minute keep-alive window; a client that is merely idle is not.

#[cfg(all(test, feature = "localhost-testing"))]
mod tests {
    use crate::common::group::{Events, GroupTestKernel};
    use crate::common::pq::*;
    use citadel_io::tokio;
    use citadel_io::tokio::net::{TcpListener, TcpStream};
    use citadel_io::tokio::sync::Notify;
    use citadel_sdk::prelude::*;
    use citadel_sdk::test_common::server_test_node;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;

    /// Relays TCP to the server until told the client vanished: then the client's half is
    /// dropped and the server's half is kept open, so the server sees nothing end.
    async fn vanishing_relay(upstream: SocketAddr) -> (SocketAddr, Arc<Notify>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let vanish = Arc::new(Notify::new());
        let vanish_for_links = vanish.clone();
        drop(tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                let mut server = TcpStream::connect(upstream).await.unwrap();
                let vanish = vanish_for_links.clone();
                drop(tokio::spawn(async move {
                    let vanished = vanish.notified();
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut client, &mut server) => {}
                        _ = vanished => std::mem::forget(server),
                    }
                }));
            }
        }));
        (addr, vanish)
    }

    fn server_node(
        policy: Option<(Duration, Duration)>,
    ) -> (impl std::future::Future<Output = ()>, SocketAddr, Slot) {
        let slot: Slot = Default::default();
        let kernel = {
            let slot = slot.clone();
            GroupTestKernel::new(
                move |remote: NodeRemote<StackedRatchet>, _: Events| async move {
                    *slot.lock().await = Some(remote);
                    Ok(())
                },
            )
        };
        let (node, addr) = server_test_node(kernel, |builder| {
            if let Some((interval, timeout)) = policy {
                let _ = builder
                    .with_server_keep_alive(KeepAlivePolicy::new(interval, timeout).unwrap());
            }
        });
        (async move { node.await.map(|_| ()).unwrap() }, addr, slot)
    }

    async fn server_remote(slot: &Slot) -> NodeRemote<StackedRatchet> {
        loop {
            if let Some(remote) = slot.lock().await.clone() {
                return remote;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn sessions_become(
        server: &NodeRemote<StackedRatchet>,
        n: usize,
        within: Duration,
    ) -> bool {
        tokio::time::timeout(within, async {
            while server.session_footprint().sessions != n {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .is_ok()
    }

    const INTERVAL: Duration = Duration::from_secs(1);
    const TIMEOUT: Duration = Duration::from_secs(4);
    /// The timeout, plus a checker period and a loaded runner's slack.
    const RELEASED_WITHIN: Duration = Duration::from_secs(15);

    #[tokio::test(flavor = "multi_thread")]
    async fn a_vanished_client_is_released_and_an_idle_one_is_kept() {
        citadel_logging::setup_log();
        let (server, server_addr, slot) = server_node(Some((INTERVAL, TIMEOUT)));
        let (relay_addr, vanish) = vanishing_relay(server_addr).await;

        let client = citadel_sdk::test_common::node_builder()
            .with_link_manager(LinkManagerMode::Legacy)
            .with_max_security_level(citadel_sdk::test_common::localhost_max_security_level())
            .with_stun_servers(citadel_sdk::test_common::LOCALHOST_STUN_SERVERS)
            .with_direct_path(citadel_sdk::prelude::DirectPathPolicy::CONSERVATIVE)
            .build(GroupTestKernel::new(
                move |remote: NodeRemote<StackedRatchet>, _: Events| async move {
                    let server = server_remote(&slot).await;
                    let user = username("vanishing");
                    let _ = remote
                        .register_with_defaults(
                            relay_addr,
                            user.as_str(),
                            user.as_str(),
                            PASSWORD,
                            CertVerification::SelfSignedAccepted,
                        )
                        .await?;
                    let _connection = login(&remote, &user, PASSWORD).await?;
                    assert!(
                        sessions_become(&server, 1, RELEASED_WITHIN).await,
                        "never admitted"
                    );

                    // Idle for well past the timeout: answered probes keep the session.
                    tokio::time::sleep(TIMEOUT * 2).await;
                    assert_eq!(
                        server.session_footprint().sessions,
                        1,
                        "an idle client was dropped"
                    );

                    vanish.notify_waiters();
                    assert!(
                        sessions_become(&server, 0, RELEASED_WITHIN).await,
                        "the server still holds a client that vanished {RELEASED_WITHIN:?} ago"
                    );
                    remote.shutdown().await
                },
            ))
            .unwrap();

        tokio::select! {
            _ = server => panic!("the server ended first"),
            res = client => {
                let _ = res.unwrap();
            }
        }
    }
}
