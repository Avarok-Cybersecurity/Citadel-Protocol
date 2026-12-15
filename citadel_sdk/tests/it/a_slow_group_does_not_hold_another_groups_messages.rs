#![cfg(not(target_family = "wasm"))]
//! A group whose broadcast the server is slow over does not hold up another group's messages.
//!
//! The server orders each group's broadcasts, holding that order while it positions, stores and
//! fans one out. It used to hold one lock for every group, so a broadcast that took long (a slow
//! store, a large fan-out) held up every group on the server. Each group now has its own.
//!
//! ```text
//! O, M: register → connect → befriend; O opens groups G1 and G2 inviting M; M joins both
//! the server takes SLOW longer over O's G1 message, while it still holds G1's order
//! O sends to G1; then M sends to G2
//! O must read M's G2 message well within SLOW
//! ```

#[cfg(all(test, feature = "localhost-testing"))]
mod tests {
    use crate::common::group::*;
    use crate::common::group_relay::*;
    use citadel_io::tokio;
    use citadel_proto::test_hooks::slow_group_answers_to;
    use citadel_sdk::prelude::*;
    use citadel_sdk::test_common::wait_for_peers;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    use uuid::Uuid;

    /// How long the server holds G1's order over the owner's message.
    const SLOW: Duration = Duration::from_secs(3);
    /// A relayed message takes milliseconds; held behind G1 it took all of `SLOW`.
    const OTHER_GROUP_WITHIN: Duration = Duration::from_secs(1);
    /// Lets the server take the owner's G1 message, and start holding its order, first.
    const G1_TAKEN: Duration = Duration::from_millis(300);

    #[tokio::test(flavor = "multi_thread")]
    async fn a_slow_group_does_not_hold_another_groups_messages() {
        citadel_logging::setup_log();
        citadel_sdk::test_common::TestBarrier::setup(2);
        let (server, server_addr, _server_remote) = probed_server();
        let owner_name = format!("gso_{}", &Uuid::new_v4().to_string()[..8]);
        let member_name = format!("gsm_{}", &Uuid::new_v4().to_string()[..8]);
        let slow_key = Arc::new(Mutex::new(None::<MessageGroupKey>));
        let sent_at = Arc::new(Mutex::new(None::<Instant>));
        let took = Arc::new(Mutex::new(None::<Duration>));

        let owner = {
            let (me, peer) = (owner_name.clone(), member_name.clone());
            let (slow_key, sent_at, took) = (slow_key.clone(), sent_at.clone(), took.clone());
            GroupTestKernel::new(
                move |remote: NodeRemote<StackedRatchet>, _events: Events| async move {
                    let conn =
                        register_connect_and_befriend(&remote, server_addr, &me, &peer).await?;
                    let invite = || Some(vec![peer.clone().into()]);
                    let options = MessageGroupOptions::default;
                    let slow = conn.create_group_with_options(invite(), options()).await?;
                    let mut other = conn.create_group_with_options(invite(), options()).await?;
                    *slow_key.lock().unwrap() = Some(slow.key());
                    wait_for_peers().await;

                    let _slow = slow_group_answers_to(conn.cid, SLOW);
                    slow.send_message(SecBuffer::from(&b"slow"[..])).await?;
                    tokio::time::sleep(G1_TAKEN).await;
                    wait_for_peers().await;
                    loop {
                        match other.recv().await {
                            Some(GroupBroadcastPayload::Message { payload, .. })
                                if payload.as_ref() == b"other" =>
                            {
                                break
                            }
                            Some(_) => {}
                            None => panic!("the owner's second group channel closed"),
                        }
                    }
                    let sent = sent_at.lock().unwrap().expect("the member never sent");
                    *took.lock().unwrap() = Some(sent.elapsed());
                    wait_for_peers().await;
                    drop((slow, other));
                    conn.shutdown_kernel().await
                },
            )
        };

        let member = {
            let (me, peer) = (member_name.clone(), owner_name.clone());
            let (slow_key, sent_at) = (slow_key.clone(), sent_at.clone());
            GroupTestKernel::new(
                move |remote: NodeRemote<StackedRatchet>, mut events: Events| async move {
                    let conn =
                        register_connect_and_befriend(&remote, server_addr, &me, &peer).await?;
                    // Both invitations may arrive before either channel opens.
                    let mut channels = Vec::new();
                    while channels.len() < 2 {
                        match events.recv().await.expect("the member's events ended") {
                            invitation @ NodeResult::GroupEvent(GroupEvent {
                                event: GroupBroadcast::Invitation { .. },
                                ..
                            }) => {
                                let _ = responses::group_invite(invitation, true, &remote).await?;
                            }
                            NodeResult::GroupChannelCreated(GroupChannelCreated {
                                channel,
                                ..
                            }) => channels.push(channel),
                            _ => {}
                        }
                    }
                    wait_for_peers().await;
                    wait_for_peers().await;
                    let slow = slow_key.lock().unwrap().expect("no slow group");
                    let other = channels
                        .iter()
                        .find(|channel| channel.key() != slow)
                        .expect("the member did not join the second group");
                    *sent_at.lock().unwrap() = Some(Instant::now());
                    other.send_message(SecBuffer::from(&b"other"[..])).await?;
                    wait_for_peers().await;
                    drop(channels);
                    conn.shutdown_kernel().await
                },
            )
        };

        run_pair(server, client_node(owner), client_node(member)).await;
        let took = took
            .lock()
            .unwrap()
            .expect("the owner never read the message");
        log::info!(target: "citadel", "The other group's message took {took:?} while the slow group held its order for {SLOW:?}");
        assert!(
            took < OTHER_GROUP_WITHIN,
            "a message to another group took {took:?}: it waited on the slow group's order"
        );
    }
}
