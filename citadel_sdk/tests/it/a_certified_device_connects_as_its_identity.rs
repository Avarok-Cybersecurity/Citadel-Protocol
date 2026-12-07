#![cfg(not(target_family = "wasm"))]
//! A device the account's identity key certified connects to a peer that pinned the identity, and
//! shows as that identity with no key change; an uncertified or revoked device builds no link; a
//! peer that pinned the device's own key from before certificates moves its pin to the identity.
//!
//! Over a real server, with real ML-DSA-65 keys. Alice dials from her phone; Bob is the end that
//! checks. Ordering is by barriers and events, never by sleeps.

#[cfg(all(test, feature = "localhost-testing"))]
mod tests {
    use crate::dials::{channel_from, offer_put_to_kernel, settings};
    use crate::group::{register_connect_and_befriend, Events, GroupTestKernel};
    use crate::kex_identity::{Key, Store};
    use citadel_io::tokio;
    use citadel_sdk::prefabs::server::empty::EmptyKernel;
    use citadel_sdk::prelude::*;
    use citadel_sdk::test_common::{
        localhost_max_security_level, server_test_node, wait_for_peers, TestBarrier,
    };
    use futures::StreamExt;
    use std::sync::Arc;
    use std::time::Duration;

    const PHONE: DeviceId = [7; 16];

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Scenario {
        /// Bob pinned Alice's identity; her phone presents the identity's certificate.
        Certified,
        /// Bob pinned Alice's identity; her phone signs with its own key and no certificate.
        Uncertified,
        /// Bob pinned Alice's identity and holds its list revoking the phone.
        Revoked,
        /// Bob pinned the phone's own key from before certificates.
        Migrated,
        /// Bob pinned Alice's identity with no list; Alice's account published one revoking the
        /// phone, which the server attaches to the phone's own key exchange.
        ServerRevoked,
    }

    impl Scenario {
        /// What Alice's refused dial reads, when it is refused.
        fn refusal(self) -> Option<&'static str> {
            match self {
                Scenario::Uncertified => Some("identity key changed"),
                Scenario::Revoked | Scenario::ServerRevoked => {
                    Some("was revoked by its identity key")
                }
                Scenario::Certified | Scenario::Migrated => None,
            }
        }
    }

    async fn one_end(
        scenario: Scenario,
        remote: NodeRemote<StackedRatchet>,
        mut events: Events,
        addr: std::net::SocketAddr,
        me: String,
        peer: String,
        published: Option<(Vec<u8>, RevocationList)>,
    ) -> Result<Option<PeerKexIdentity>, NetworkError> {
        let conn = register_connect_and_befriend(&remote, addr, &me, &peer).await?;
        let is_alice = me.starts_with("a_");
        if let (true, Some((identity_key, list))) = (is_alice, published) {
            let removed = conn.publish_revocations(identity_key, list).await?;
            assert!(removed.is_empty(), "this account enrolled no devices");
        }
        let target = conn.find_target(conn.cid, peer.clone()).await?;
        let dial = || {
            target.connect_to_peer_custom(
                settings(SecurityLevel::Standard),
                UdpMode::Disabled,
                None,
            )
        };
        wait_for_peers().await;
        let identity = match (is_alice, scenario.refusal()) {
            (true, Some(reads)) => {
                let refused = dial().await.expect_err("the exchange is refused");
                assert!(refused.to_string().contains(reads), "refused as: {refused}");
                None
            }
            (false, Some(_)) => {
                let offer = offer_put_to_kernel(&mut events).await;
                citadel_sdk::responses::peer_connect(offer, true, &remote, None).await?;
                None
            }
            (true, None) | (false, None) => {
                let channel = if is_alice {
                    channel_from(Some(dial()), &mut events).await
                } else {
                    let offer = offer_put_to_kernel(&mut events).await;
                    citadel_sdk::responses::peer_connect(offer, true, &remote, None).await?;
                    channel_from(None::<std::future::Pending<_>>, &mut events).await
                };
                let identity = channel.peer_kex_identity().cloned();
                let (mut tx, mut rx) = channel.split();
                tx.send(SecBuffer::from(me.as_bytes())).await?;
                let heard = tokio::time::timeout(crate::dials::DEADLINE, rx.next())
                    .await
                    .expect("the peer's message")
                    .unwrap_or_else(|| {
                        panic!("{me}: the channel closed before the peer's message")
                    });
                assert_eq!(heard.as_ref(), peer.as_bytes());
                // Both ends heard each other before either drops its channel.
                wait_for_peers().await;
                identity
            }
        };
        if scenario.refusal().is_some() {
            wait_for_peers().await;
        }
        conn.shutdown_kernel().await?;
        Ok(identity)
    }

    async fn run(scenario: Scenario) {
        citadel_logging::setup_log();
        TestBarrier::setup(2);
        let (server, addr) = server_test_node(EmptyKernel::<StackedRatchet>::default(), |_| {});
        let tag = uuid::Uuid::new_v4().to_string()[..8].to_string();
        let (a, b) = (format!("a_{tag}"), format!("b_{tag}"));
        let (identity, phone) = (Key::new(1), Key::new(3));
        let (identity_key, phone_key) = (identity.public(), phone.public());
        let certificate =
            DeviceCertificate::issue(identity.signing(), PHONE, phone_key.clone(), 1, 0, None)
                .unwrap();
        let revoking = RevocationList::issue(identity.signing(), 1, vec![PHONE]).unwrap();
        let alice = Arc::new(match scenario {
            Scenario::Uncertified => Store::new(phone),
            _ => Store::device(phone, identity_key.clone(), certificate),
        });
        let bob = Arc::new(match scenario {
            Scenario::Certified | Scenario::Uncertified => {
                Store::new(Key::new(2)).pinning(identity_key.clone(), None)
            }
            Scenario::Revoked => {
                Store::new(Key::new(2)).pinning(identity_key.clone(), Some(revoking.clone()))
            }
            Scenario::ServerRevoked => Store::new(Key::new(2)).pinning(identity_key.clone(), None),
            Scenario::Migrated => Store::new(Key::new(2)).pinning(phone_key.clone(), None),
        });
        let published =
            (scenario == Scenario::ServerRevoked).then(|| (identity_key.clone(), revoking.clone()));
        let node = |me: String, peer: String, store: Arc<Store>| {
            let published = published.clone();
            let port: P2pKexIdentities = store.clone();
            citadel_sdk::test_common::node_builder()
                .with_link_manager(LinkManagerMode::Legacy)
                .with_stun_servers(citadel_sdk::test_common::LOCALHOST_STUN_SERVERS)
                .with_direct_path(citadel_sdk::prelude::DirectPathPolicy::CONSERVATIVE)
                .with_max_security_level(localhost_max_security_level())
                .with_p2p_kex_identity(port)
                .build(GroupTestKernel::new(move |remote, events| async move {
                    let identity = one_end(scenario, remote, events, addr, me, peer, published);
                    store.record_channel(identity.await?);
                    Ok(())
                }))
                .unwrap()
        };
        let clients = futures::future::try_join(
            node(a, b.clone(), alice.clone()),
            node(b, format!("a_{tag}"), bob.clone()),
        );
        let outcome = citadel_io::time::runnable_timeout(Duration::from_secs(150), async move {
            tokio::select! {
                res = server => Err(NetworkError::msg(format!("server ended: {:?}", res.map(|_| ())))),
                res = clients => res.map(|_| ()),
            }
        })
        .await
        .expect("test timed out");
        outcome.unwrap_or_else(|err| panic!("{scenario:?}: {err}"));
        match scenario {
            Scenario::Certified | Scenario::Migrated => {
                let as_identity = PeerKexIdentity::Signed {
                    identity_key: identity_key.clone(),
                    device: Some(PHONE),
                };
                assert_eq!(
                    bob.channel(),
                    Some(as_identity),
                    "{scenario:?}: Bob's channel"
                );
                assert!(
                    bob.changes().is_empty(),
                    "{scenario:?}: no key change shown"
                );
            }
            Scenario::Uncertified => {
                assert_eq!(bob.channel(), None);
                let shown: Vec<Vec<u8>> = bob.changes().into_iter().map(|c| c.1).collect();
                assert_eq!(
                    shown,
                    vec![phone_key.clone()],
                    "the phone is flagged as a change"
                );
            }
            Scenario::Revoked | Scenario::ServerRevoked => {
                assert_eq!(bob.channel(), None);
                assert!(
                    bob.changes().is_empty(),
                    "a revoked device is not a key change"
                );
            }
        }
        if scenario == Scenario::Migrated {
            let saved = bob.saved();
            let moved = saved.iter().find(|update| update.replaces.is_some());
            assert_eq!(moved.map(|u| &u.identity_key), Some(&identity_key));
            assert_eq!(moved.and_then(|u| u.replaces.clone()), Some(phone_key));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn a_certified_device_shows_as_its_identity_with_no_key_change() {
        run(Scenario::Certified).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn an_uncertified_device_is_flagged_as_a_changed_key() {
        run(Scenario::Uncertified).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn a_revoked_device_builds_no_link() {
        run(Scenario::Revoked).await;
    }

    /// Control: return `auth` unchanged from `kex_revocations::attach` → the phone's exchange
    /// carries no list, and Bob builds the link.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn a_device_revoked_on_the_server_builds_no_link() {
        run(Scenario::ServerRevoked).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn a_peer_that_pinned_the_device_key_moves_to_the_identity() {
        run(Scenario::Migrated).await;
    }
}
