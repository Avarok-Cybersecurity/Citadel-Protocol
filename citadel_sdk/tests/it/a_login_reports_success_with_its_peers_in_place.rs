#![cfg(not(target_family = "wasm"))]
//! A login is reported once the peers the server sent with it are in the account.
//!
//! A peer registered while this account was away reaches it only in the list its next login
//! brings. The client used to report the login first and fold the list in afterwards, behind the
//! write that keeps the server's browser URL. On a slow store (a browser's IndexedDB) a caller
//! that connected to the peer straight after the login was told "Target pair not found".

#[cfg(all(test, feature = "localhost-testing"))]
mod tests {
    use crate::common::group::{Events, GroupTestKernel};
    use crate::common::pq::*;
    use citadel_io::tokio;
    use citadel_sdk::prefabs::server::empty::EmptyKernel;
    use citadel_sdk::prelude::*;
    use citadel_sdk::test_common::server_test_node;
    use std::time::Duration;
    use uuid::Uuid;

    const WITHIN: Duration = Duration::from_secs(20);
    /// Long enough for the request to reach the server and be kept; nobody is there to answer it.
    const UNANSWERED: Duration = Duration::from_secs(3);

    async fn register(
        remote: &NodeRemote<StackedRatchet>,
        addr: std::net::SocketAddr,
        user: &str,
    ) -> Result<u64, NetworkError> {
        let registered = remote
            .register_with_defaults(
                addr,
                user,
                user,
                PASSWORD,
                CertVerification::SelfSignedAccepted,
            )
            .await?;
        Ok(registered.cid)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_peer_registered_while_away_is_found_as_soon_as_the_login_returns() {
        citadel_logging::setup_log();
        // The browser URL makes the login keep something before its peer list, as a server
        // that serves browsers does.
        let web = WebSocketEndpoint::parse("wss://edge.invalid/ws").expect("a valid URL");
        let (server, addr) = server_test_node(EmptyKernel::<StackedRatchet>::default(), |b| {
            let _ = b.with_web_endpoint(web);
        });
        let store = std::env::temp_dir().join(format!("login-peers-{}", Uuid::new_v4()));
        let (asker, asked) = (username("asker"), username("asked"));

        let client = citadel_sdk::test_common::node_builder()
            .with_link_manager(LinkManagerMode::Legacy)
            .with_max_security_level(citadel_sdk::test_common::localhost_max_security_level())
            .with_stun_servers(citadel_sdk::test_common::LOCALHOST_STUN_SERVERS)
            .with_direct_path(citadel_sdk::prelude::DirectPathPolicy::CONSERVATIVE)
            .with_backend(BackendType::Filesystem(store.to_string_lossy().to_string()))
            .build(GroupTestKernel::new(
                move |remote: NodeRemote<StackedRatchet>, _events: Events| async move {
                    register(&remote, addr, &asker).await?;
                    let asked_cid = register(&remote, addr, &asked).await?;

                    // Asked while away, answered by asking back: the server pairs the two, and
                    // the asker, gone, is not told.
                    let conn = login(&remote, &asker, PASSWORD).await?;
                    let request = conn.propose_target(conn.cid, asked.clone()).await?;
                    let waited = tokio::time::timeout(UNANSWERED, request.register_to_peer()).await;
                    assert!(waited.is_err(), "nobody was there to answer: {waited:?}");
                    conn.disconnect().await?;
                    let conn = login(&remote, &asked, PASSWORD).await?;
                    let back = conn.propose_target(conn.cid, asker.clone()).await?;
                    let status = tokio::time::timeout(WITHIN, back.register_to_peer())
                        .await
                        .expect("asking back was not answered")?;
                    assert!(status.is_accepted(), "asking back was refused: {status:?}");
                    conn.disconnect().await?;

                    let conn = login(&remote, &asker, PASSWORD).await?;
                    let found = conn.find_target(conn.cid, asked_cid).await;
                    assert!(
                        found.is_ok(),
                        "the login returned before the peer it brought was in the account: {:?}",
                        found.err()
                    );
                    conn.disconnect().await?;
                    remote.shutdown().await
                },
            ))
            .unwrap();

        let outcome = tokio::select! {
            res = server => panic!("the server ended first: {:?}", res.err()),
            res = client => res,
        };
        let _ = std::fs::remove_dir_all(&store);
        let _ = outcome.unwrap();
    }
}
