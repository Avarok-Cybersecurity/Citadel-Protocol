#![cfg(not(target_family = "wasm"))]
//! A request to someone who was away outlives its asker's session. When the one asked comes back
//! and asks the asker in turn, that is the answer: the server connects the two at once, though
//! the asker is no longer there to be told.

#[cfg(all(test, feature = "localhost-testing"))]
mod tests {
    use crate::common::group::{Events, GroupTestKernel};
    use crate::common::pq::*;
    use citadel_io::tokio;
    use citadel_sdk::prelude::*;
    use std::time::Duration;

    const WITHIN: Duration = Duration::from_secs(20);
    /// Long enough for the request to reach the server and be kept; nobody is there to answer it.
    const UNANSWERED: Duration = Duration::from_secs(3);

    async fn server_remote(slot: &Slot) -> NodeRemote<StackedRatchet> {
        tokio::time::timeout(WITHIN, async {
            loop {
                if let Some(remote) = slot.lock().await.clone() {
                    return remote;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the server's kernel did not start")
    }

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
    async fn asking_back_connects_the_two_while_the_asker_is_away() {
        citadel_logging::setup_log();
        let (server, addr, slot) = server(Default::default(), None, None);
        let (asker, asked) = (username("asker"), username("asked"));

        let client = citadel_sdk::test_common::node_builder()
            .with_link_manager(LinkManagerMode::Legacy)
            .with_max_security_level(citadel_sdk::test_common::localhost_max_security_level())
            .with_stun_servers(citadel_sdk::test_common::LOCALHOST_STUN_SERVERS)
            .with_direct_path(citadel_sdk::prelude::DirectPathPolicy::CONSERVATIVE)
            .build(GroupTestKernel::new(
                move |remote: NodeRemote<StackedRatchet>, _events: Events| async move {
                    let pers = server_remote(&slot)
                        .await
                        .account_manager()
                        .get_persistence_handler()
                        .clone();
                    let asker_cid = register(&remote, addr, &asker).await?;
                    let asked_cid = register(&remote, addr, &asked).await?;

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
                    for (one, other) in [(asker_cid, asked_cid), (asked_cid, asker_cid)] {
                        assert!(
                            pers.hyperlan_peer_exists(one, other).await?,
                            "the server has not registered {one} with {other}"
                        );
                    }
                    conn.disconnect().await?;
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
