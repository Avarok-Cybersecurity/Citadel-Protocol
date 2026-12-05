#![cfg(not(target_family = "wasm"))]
//! Mail a server holds for an account leaves its mailbox only once the account's client has
//! confirmed the login that carried it (its `SUCCESS_ACK`), not when the login reads it. Until
//! then a stopped server or a dropped link hands the same mail over at the next login.

#[cfg(all(test, feature = "localhost-testing"))]
mod tests {
    use crate::common::group::{Events, GroupTestKernel};
    use crate::common::pq::*;
    use citadel_io::tokio;
    use citadel_sdk::prelude::*;
    use std::time::Duration;
    use uuid::Uuid;

    const WITHIN: Duration = Duration::from_secs(10);

    fn invitation(sender: u64, target: u64) -> PeerSignal {
        PeerSignal::PostRegister {
            peer_conn_type: PeerConnectionType::LocalGroupPeer {
                session_cid: sender,
                peer_cid: target,
            },
            inviter_username: "sender".to_string(),
            invitee_username: None,
            ticket_opt: None,
            invitee_response: None,
        }
    }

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

    #[tokio::test(flavor = "multi_thread")]
    async fn mail_leaves_the_mailbox_once_its_login_is_confirmed() {
        citadel_logging::setup_log();
        let (server, addr, slot) = server(Default::default(), None, None);
        let user = username("mailed");

        let client = citadel_sdk::test_common::node_builder()
            .with_link_manager(LinkManagerMode::Legacy)
            .with_max_security_level(citadel_sdk::test_common::localhost_max_security_level())
            .with_stun_servers(citadel_sdk::test_common::LOCALHOST_STUN_SERVERS)
            .with_direct_path(citadel_sdk::prelude::DirectPathPolicy::CONSERVATIVE)
            .build(GroupTestKernel::new(
                move |remote: NodeRemote<StackedRatchet>, mut events: Events| async move {
                    let pers = server_remote(&slot)
                        .await
                        .account_manager()
                        .get_persistence_handler()
                        .clone();
                    let cid = remote
                        .register_with_defaults(
                            addr,
                            user.as_str(),
                            user.as_str(),
                            PASSWORD,
                            CertVerification::SelfSignedAccepted,
                        )
                        .await?
                        .cid;
                    let key = format!("1/{}", Uuid::new_v4());
                    let held = invitation(1, cid).serialize_to_vector().unwrap();
                    let _ = pers
                        .store_byte_map_value(cid, 0, PEER_MAILBOX_MAP, &key, held)
                        .await?;

                    let _connection = login(&remote, &user, PASSWORD).await?;
                    let delivered = tokio::time::timeout(WITHIN, async {
                        while let Some(event) = events.recv().await {
                            if let NodeResult::MailboxDelivery(delivery) = event {
                                return delivery;
                            }
                        }
                        panic!("the client's events ended")
                    })
                    .await
                    .expect("the login carried no mail");
                    let MailboxTransfer::Signals(signals) = delivered.items;
                    assert_eq!(signals.len(), 1);

                    tokio::time::timeout(WITHIN, async {
                        while !pers
                            .get_byte_map_values_by_key(cid, 0, PEER_MAILBOX_MAP)
                            .await
                            .unwrap()
                            .is_empty()
                        {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    })
                    .await
                    .expect("confirmed mail is still held");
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
