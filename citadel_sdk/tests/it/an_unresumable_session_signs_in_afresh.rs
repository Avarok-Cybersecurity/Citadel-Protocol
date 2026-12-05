#![cfg(not(target_family = "wasm"))]
//! A session that cannot carry on whole over a healed link is not reattached: the server refuses,
//! says why (`HealStep::Refused`), and ends it, and the client signs in afresh. Two causes
//! (`docs/c2s-journal.md`): the client's journal let go of a frame the server never received, and
//! a rekey round abandoned while the link was down, which a resend could finish on one end only.

#[cfg(all(test, feature = "localhost-testing"))]
mod tests {
    use crate::common::half_open::{login_after_local_teardown, standard};
    use crate::common::journal_rig::{next_step, run, Rig, GROUP_HEADER, PATIENCE};
    use citadel_io::tokio;
    use citadel_sdk::prelude::*;
    use citadel_sdk::test_common::localhost_link_policy;
    use futures::StreamExt;
    use std::time::Duration;

    /// A rekey the peer never answers is abandoned at the ratchet manager's second idle tick after
    /// it was declared: within 120s (`RatchetManager::rekey`, `ACTIVE_REKEY_TIMEOUT`). The link
    /// stays down past that. The manager's ticks run on the runtime's clock, which a test cannot
    /// move while real sockets are open.
    const ROUND_ABANDONED_WITHIN: Duration = Duration::from_secs(125);

    /// The heal's steps until it ends; the last one is returned.
    async fn heal_ends(rig: &mut Rig) -> HealStep {
        loop {
            match next_step(&mut rig.steps).await {
                HealStep::Failed { .. } => continue,
                end => return end,
            }
        }
    }

    /// Signs in again once the refused session is gone on both ends, and echoes over it.
    async fn signs_in_afresh(
        conn: &CitadelClientServerConnection<StackedRatchet>,
        rig: &Rig,
    ) -> Result<(), NetworkError> {
        let fresh = login_after_local_teardown(
            conn.remote(),
            &rig.username,
            "password123",
            standard(false),
        )
        .await?;
        assert_eq!(
            fresh.cid, conn.cid,
            "a fresh sign-in keeps the account's CID"
        );
        let mut fresh = fresh;
        let (mut tx, mut rx) = fresh.take_channel().unwrap().split();
        tx.send(SecBuffer::from(&b"signed in afresh"[..])).await?;
        let echo = tokio::time::timeout(PATIENCE, rx.next()).await;
        let echo = echo.expect("no echo after the fresh sign-in");
        assert_eq!(
            echo.expect("the channel ended").as_ref(),
            b"signed in afresh"
        );
        Ok(())
    }

    #[citadel_io::tokio::test(flavor = "multi_thread")]
    async fn a_journal_past_its_bound_refuses_the_reattach_and_the_client_signs_in_afresh() {
        let mut policy = localhost_link_policy();
        policy.journal = JournalPolicy {
            max_frames: 8,
            max_bytes: 1024 * 1024,
            ack_every: 1,
        };
        run(policy, |mut conn, mut rig| async move {
            let (mut tx, _rx) = conn.take_channel().unwrap().split();
            rig.proxy.withhold.arm(GROUP_HEADER.0, GROUP_HEADER.1);
            for i in 0..32u8 {
                tx.send(SecBuffer::from(&[i][..])).await?;
            }
            tokio::time::timeout(PATIENCE, rig.proxy.withhold.withheld_at_least(32))
                .await
                .expect("the client never wrote its messages");
            rig.proxy.cut();
            assert_eq!(
                heal_ends(&mut rig).await,
                HealStep::Refused {
                    reason: ReattachRefusal::JournalOverflow
                }
            );
            signs_in_afresh(&conn, &rig).await?;
            conn.shutdown_kernel().await
        })
        .await;
    }

    #[citadel_io::tokio::test(flavor = "multi_thread")]
    async fn a_rekey_abandoned_while_the_link_was_down_is_rolled_back_by_a_fresh_sign_in() {
        run(localhost_link_policy(), |mut conn, mut rig| async move {
            let _channel = conn.take_channel().unwrap();
            rig.proxy.withhold.arm(GROUP_HEADER.0, GROUP_HEADER.1);
            // The caller stops waiting after 60s; the round is abandoned on the client later. The
            // server never saw it begin.
            let rekey = async {
                let _ = conn.rekey().await;
            };
            let outage = async {
                tokio::time::timeout(PATIENCE, rig.proxy.withhold.withheld())
                    .await
                    .expect("the client never wrote the rekey's first frame");
                let down_since = tokio::time::Instant::now();
                rig.proxy.refuse(true);
                rig.proxy.cut();
                let wait = match next_step(&mut rig.steps).await {
                    HealStep::Failed {
                        next_retry_in: Some(wait),
                        ..
                    } => wait,
                    other => panic!("the first attempt was meant to fail: {other:?}"),
                };
                tokio::time::sleep_until(down_since + ROUND_ABANDONED_WITHIN).await;
                wait
            };
            let ((), wait) = futures::join!(rekey, outage);
            rig.proxy.refuse(false);
            rig.clock.advance(wait);
            assert_eq!(
                heal_ends(&mut rig).await,
                HealStep::Refused {
                    reason: ReattachRefusal::RekeyAbandoned
                }
            );
            signs_in_afresh(&conn, &rig).await?;
            conn.shutdown_kernel().await
        })
        .await;
    }
}
