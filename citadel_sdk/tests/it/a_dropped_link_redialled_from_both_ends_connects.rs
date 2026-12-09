#![cfg(not(target_family = "wasm"))]
//! A link one end drops while both ends redial comes back, promptly.
//!
//! What two agents do when a person raises one chat's encryption level (citadel-workspace
//! `chat-level-change.ts`; CI job 147934890318 waited out the 60 s connect timeout twice). The
//! dropping end redials at the new level, and its disconnect of the old link reaches the server
//! after that redial: an agent's channel drop signal rides `try_send` behind it. Here the two go
//! out in that order on purpose, so the order is fixed, not raced. The redial is therefore made
//! over the still-live link, and its offer reaches the peer before the link's end does; the peer
//! leaves that offer, as the agent's answer did ("No pending connection request"), hears the link
//! end and redials, as its supervisor does for a peer it just lost.
//!
//! Which end drops is chosen by CID, since the client's crossing tiebreak is: the higher CID
//! defers to the lower one's dial. Both ends must hold the new link well inside the 60 s connect
//! timeout.
//!
//! Ordering is by events and barriers, never by sleeps.

#[cfg(all(test, feature = "localhost-testing"))]
mod tests {
    use crate::dials::{post_connect, settings};
    use crate::group::{register_connect_and_befriend, Events};
    use crate::lane::{open_link, run_pair};
    use citadel_io::tokio;
    use citadel_sdk::prelude::*;
    use citadel_sdk::test_common::wait_for_peers;
    use futures::StreamExt;
    use std::time::Duration;

    /// Well inside the protocol's 60 s connect timeout: a crossing that waits it out fails here.
    const REDIAL_DEADLINE: Duration = Duration::from_secs(15);

    /// Which end drops the link and redials first.
    #[derive(Clone, Copy, Debug)]
    enum Dropper {
        HigherCid,
        LowerCid,
    }

    /// The new link, from this end's dial (if any) or from an inbound offer, which is accepted
    /// as an agent accepts one; whatever else happened is in the panic, if nothing arrives.
    async fn new_link(
        remote: &NodeRemote<StackedRatchet>,
        events: &mut Events,
        dial: Option<
            impl std::future::Future<
                Output = Result<
                    citadel_sdk::remote_ext::results::PeerConnectSuccess<StackedRatchet>,
                    NetworkError,
                >,
            >,
        >,
        me: &str,
    ) -> PeerChannel<StackedRatchet> {
        let has_dial = dial.is_some();
        let dial = async move {
            match dial {
                Some(dial) => dial.await,
                None => std::future::pending().await,
            }
        };
        tokio::pin!(dial);
        let mut dial_failed: Option<String> = None;
        let mut answers: Vec<String> = Vec::new();
        let wait = async {
            loop {
                tokio::select! {
                    result = &mut dial, if dial_failed.is_none() => match result {
                        Ok(success) => return success.channel,
                        Err(err) => dial_failed = Some(err.into_string()),
                    },
                    event = events.recv() => match event {
                        Some(NodeResult::PeerChannelCreated(created)) => return *created.channel,
                        Some(NodeResult::PeerEvent(PeerEvent {
                            event: offer @ PeerSignal::PostConnect { invitee_response: None, .. },
                            ..
                        })) => {
                            let answered = citadel_sdk::responses::peer_connect(offer, true, remote, None).await;
                            answers.push(format!("{:?}", answered.map(|_| ()).map_err(|e| e.into_string())));
                        }
                        Some(_) => {}
                        None => panic!("{me}: the event stream ended before a channel"),
                    },
                }
            }
        };
        tokio::time::timeout(REDIAL_DEADLINE, wait).await.unwrap_or_else(|_| {
            panic!(
                "{me}: no link within {REDIAL_DEADLINE:?} of the crossed redials \
                 (dialled: {has_dial}; dial failed: {dial_failed:?}; answers to offers: {answers:?})"
            )
        })
    }

    /// Waits for the end of the first link, leaving any offer that comes first unanswered.
    async fn hear_the_link_end(events: &mut Events, me: &str) -> bool {
        let mut offered_first = false;
        let wait = async {
            while let Some(event) = events.recv().await {
                match event {
                    NodeResult::PeerEvent(PeerEvent {
                        event:
                            PeerSignal::PostConnect {
                                invitee_response: None,
                                ..
                            },
                        ..
                    }) => offered_first = true,
                    NodeResult::PeerEvent(PeerEvent {
                        event: PeerSignal::Disconnect { .. },
                        ..
                    }) => return,
                    _ => {}
                }
            }
            panic!("{me}: the event stream ended before the link's end");
        };
        tokio::time::timeout(REDIAL_DEADLINE, wait)
            .await
            .unwrap_or_else(|_| panic!("{me}: the link's end was never heard"));
        offered_first
    }

    async fn one_end(
        dropper: Dropper,
        remote: NodeRemote<StackedRatchet>,
        mut events: Events,
        addr: std::net::SocketAddr,
        me: String,
        peer: String,
    ) -> Result<(), NetworkError> {
        let conn = register_connect_and_befriend(&remote, addr, &me, &peer).await?;
        let target = conn.find_target(conn.cid, peer.clone()).await?;
        let link = target.try_as_peer_connection().await?;
        let peer_cid = link.get_original_target_cid();
        wait_for_peers().await;

        let first = open_link(&remote, &target, &mut events, &me, SecurityLevel::Standard).await?;
        let halves = first.split();
        wait_for_peers().await;

        let drops = match dropper {
            Dropper::HigherCid => conn.cid > peer_cid,
            Dropper::LowerCid => conn.cid < peer_cid,
        };
        let second = if drops {
            // The redial, then the disconnect, on one ordered stream.
            let redial = NodeRequest::PeerCommand(PeerCommand {
                session_cid: conn.cid,
                command: post_connect(link, SecurityLevel::Extreme),
            });
            remote.send(redial).await?;
            target.disconnect().await?;
            drop(halves);
            new_link(&remote, &mut events, None::<std::future::Pending<_>>, &me).await
        } else {
            let offered_first = hear_the_link_end(&mut events, &me).await;
            assert!(
                offered_first,
                "{me}: the redial's offer arrives before the link's end"
            );
            drop(halves);
            let redial = target.connect_to_peer_custom(
                settings(SecurityLevel::Standard),
                UdpMode::Disabled,
                None,
            );
            new_link(&remote, &mut events, Some(redial), &me).await
        };

        let (mut tx, mut rx) = second.split();
        tx.send(SecBuffer::from(me.as_bytes())).await?;
        let heard = tokio::time::timeout(REDIAL_DEADLINE, rx.next())
            .await
            .map_err(|_| NetworkError::msg(format!("{me}: no message over the new link")))?
            .ok_or_else(|| NetworkError::msg(format!("{me}: the new link closed")))?;
        assert_eq!(heard.as_ref(), peer.as_bytes());
        wait_for_peers().await;
        conn.shutdown_kernel().await
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn a_link_the_higher_cid_drops_while_both_redial_comes_back() {
        run_pair(|r, e, a, me, p| one_end(Dropper::HigherCid, r, e, a, me, p)).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn a_link_the_lower_cid_drops_while_both_redial_comes_back() {
        run_pair(|r, e, a, me, p| one_end(Dropper::LowerCid, r, e, a, me, p)).await;
    }
}
