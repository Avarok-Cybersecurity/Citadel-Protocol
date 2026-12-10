#![cfg(not(target_family = "wasm"))]
//! A group that ends takes its unanswered invitations with it: an invitee who has neither accepted
//! nor declined is told, so nothing keeps offering them a group that is gone.
//!
//! The server told only the members who had joined. An invitee kept the invitation, and learnt it
//! was dead by accepting it and being refused.
//!
//! ```text
//! O and A befriend; O creates a group inviting A; A hears the invitation and answers nothing
//! O ends the group; A is told it is gone, and why
//! ```

#[cfg(all(test, feature = "localhost-testing"))]
mod tests {
    use crate::common::group::*;
    use crate::common::group_relay::*;
    use crate::common::group_succession::*;
    use citadel_io::tokio;
    use citadel_io::tokio::sync::Barrier;
    use citadel_sdk::prelude::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use uuid::Uuid;

    /// The group this session was invited to, and why it ended, without ever joining it.
    async fn withdrawn(events: &mut Events) -> (MessageGroupKey, GroupEndReason) {
        tokio::time::timeout(REJOIN_DEADLINE, async {
            loop {
                match events.recv().await {
                    Some(NodeResult::GroupEvent(GroupEvent {
                        event: GroupBroadcast::Disconnected { key, reason },
                        ..
                    })) => return (key, reason),
                    Some(_) => continue,
                    None => panic!("the events ended before the invitee was told"),
                }
            }
        })
        .await
        .expect("the invitee was never told its group ended")
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_invitee_who_has_not_answered_is_told_the_group_ended() {
        citadel_logging::setup_log();
        citadel_sdk::test_common::TestBarrier::setup(2);
        let (server, addr, _server_remote) = probed_server();
        let owner_name = format!("gwo_{}", &Uuid::new_v4().to_string()[..8]);
        let invitee_name = format!("gwi_{}", &Uuid::new_v4().to_string()[..8]);
        let invited = Arc::new(Barrier::new(2));
        let told = Arc::new(Barrier::new(2));
        let invitee_told = Arc::new(AtomicBool::new(false));

        let owner = {
            let (me, peer) = (owner_name.clone(), invitee_name.clone());
            let (invited, told) = (invited.clone(), told.clone());
            GroupTestKernel::new(
                move |remote: NodeRemote<StackedRatchet>, _events: Events| async move {
                    let conn = register_connect_and_befriend(&remote, addr, &me, &peer).await?;
                    let mut channel = conn
                        .create_group_with_options(
                            Some(vec![UserIdentifier::from(peer)]),
                            MessageGroupOptions::default(),
                        )
                        .await?;
                    invited.wait().await;
                    channel.end().await?;
                    let ended = next_on_channel(&mut channel, "EndResponse", |event| match event {
                        GroupBroadcast::EndResponse { success, .. } => Some(*success),
                        _ => None,
                    })
                    .await;
                    assert!(ended, "the owner's End was refused");
                    told.wait().await;
                    drop(channel);
                    conn.shutdown_kernel().await
                },
            )
        };

        let invitee = {
            let (me, peer) = (invitee_name.clone(), owner_name.clone());
            let (invited, told) = (invited.clone(), told.clone());
            let invitee_told = invitee_told.clone();
            GroupTestKernel::new(
                move |remote: NodeRemote<StackedRatchet>, mut events: Events| async move {
                    let conn = register_connect_and_befriend(&remote, addr, &me, &peer).await?;
                    let NodeResult::GroupEvent(GroupEvent {
                        event: GroupBroadcast::Invitation { key: offered, .. },
                        ..
                    }) = next_invitation(&mut events).await
                    else {
                        panic!("not an invitation")
                    };
                    invited.wait().await;
                    let (key, reason) = withdrawn(&mut events).await;
                    assert_eq!(key, offered);
                    assert_eq!(reason, GroupEndReason::ClosedByOwner);
                    invitee_told.store(true, Ordering::SeqCst);
                    told.wait().await;
                    conn.shutdown_kernel().await
                },
            )
        };

        run_pair(server, client_node(owner), client_node(invitee)).await;
        assert!(invitee_told.load(Ordering::SeqCst));
    }
}
