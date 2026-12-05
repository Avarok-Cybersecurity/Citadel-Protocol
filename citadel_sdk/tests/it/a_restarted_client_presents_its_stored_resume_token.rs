#![cfg(not(target_family = "wasm"))]
//! A client that restarted while its server still held its session presents the resume token it
//! kept on disk, so its next login replaces its own dead session instead of being refused until
//! the server's keep-alive lets that session go.
//!
//! The first node vanishes without its link closing at the server (a laptop that slept, an agent
//! killed on a dead network); a second node on the same backend directory, with nothing of the
//! first in memory, logs in without forcing.

#[cfg(all(test, feature = "localhost-testing"))]
mod tests {
    use crate::common::link_kill::KillableProxy;
    use crate::common::{NodeState, ReconnectionTestKernel};
    use citadel_io::tokio;
    use citadel_io::tokio::sync::oneshot;
    use citadel_sdk::prelude::*;
    use citadel_sdk::test_common::{server_info, LOCALHOST_STUN_SERVERS};
    use std::sync::Arc;
    use std::time::Duration;
    use uuid::Uuid;

    const PASSWORD: &str = "password123";

    fn client<K: NetKernel<StackedRatchet> + 'static>(
        kernel: K,
        backend: &std::path::Path,
    ) -> NodeFuture<'static, K> {
        citadel_sdk::test_common::node_builder()
            .with_link_manager(LinkManagerMode::Legacy)
            .with_stun_servers(LOCALHOST_STUN_SERVERS)
            .with_direct_path(citadel_sdk::prelude::DirectPathPolicy::CONSERVATIVE)
            .with_max_security_level(citadel_sdk::test_common::localhost_max_security_level())
            .with_backend(BackendType::Filesystem(
                backend.to_string_lossy().to_string(),
            ))
            .build(kernel)
            .unwrap()
    }

    #[citadel_io::tokio::test(flavor = "multi_thread")]
    async fn a_restarted_client_replaces_its_own_held_session() {
        citadel_logging::setup_log();
        let (server, server_addr) = server_info::<StackedRatchet>();
        let proxy = KillableProxy::start(server_addr).await;
        let backend = std::env::temp_dir().join(format!("restarted-client-{}", Uuid::new_v4()));
        let username = Uuid::new_v4().to_string();
        let (connected, first_is_up) = oneshot::channel::<()>();

        let first = {
            let (username, proxy) = (username.clone(), proxy.clone());
            ReconnectionTestKernel::new(
                Arc::new(NodeState::default()),
                move |remote: NodeRemote<StackedRatchet>, _| async move {
                    let _ = remote
                        .register_with_defaults(
                            proxy.addr,
                            &username,
                            &username,
                            PASSWORD,
                            CertVerification::SelfSignedAccepted,
                        )
                        .await?;
                    let _held = remote
                        .connect_with_defaults(
                            AuthenticationRequest::credentialed(username, PASSWORD),
                            CertVerification::SelfSignedAccepted,
                        )
                        .await?;
                    // The token is written in the background; give it a moment to land.
                    citadel_io::tokio::time::sleep(Duration::from_millis(500)).await;
                    proxy.vanish();
                    connected.send(()).unwrap();
                    remote.shutdown().await
                },
            )
        };
        let second = ReconnectionTestKernel::new(
            Arc::new(NodeState::default()),
            move |remote: NodeRemote<StackedRatchet>, _| async move {
                let _replaced = remote
                    .connect_with_defaults(
                        AuthenticationRequest::credentialed(username, PASSWORD),
                        CertVerification::SelfSignedAccepted,
                    )
                    .await?;
                remote.shutdown().await
            },
        );

        let first = client(first, &backend);
        let backend_second = backend.clone();
        let restarted = async move {
            first.await?;
            first_is_up.await.unwrap();
            client(second, &backend_second).await
        };
        let result = citadel_io::time::runnable_timeout(Duration::from_secs(60), async move {
            citadel_io::tokio::select! {
                res = server => Err(NetworkError::msg(format!("the server ended first: {:?}", res.map(|_| ())))),
                res = restarted => res.map(|_| ()),
            }
        })
        .await
        .expect("the test timed out");
        let _ = std::fs::remove_dir_all(&backend);
        assert!(result.is_ok(), "{result:?}");
    }
}
