#![cfg(not(target_family = "wasm"))]
//! The C2S journal (`docs/c2s-journal.md`): every frame a cut link lost reaches the other end over
//! the healed one, once and in order, rekey frames included. The proxy kills the link at a chosen
//! frame and loses everything the client wrote after it, as a link dying mid-write does, so the
//! loss happens every run rather than only when a loaded machine cuts the link in time.

#[cfg(all(test, feature = "localhost-testing"))]
mod tests {
    use crate::common::journal_rig::{run, Rig, GROUP_HEADER, NO_FRAME, PATIENCE};
    use citadel_io::tokio;
    use citadel_sdk::prelude::*;
    use citadel_sdk::test_common::localhost_link_policy;
    use futures::StreamExt;

    const ROUND: usize = 100;

    /// Kills the link at the next message after `lost` have died with earlier links, waits until
    /// `lost + n` have, then cuts it and waits for the heal's dial. The healed link is read frame
    /// by frame again, so a later round can kill it too.
    async fn lose_then_cut(rig: &Rig, lost: usize, n: usize) {
        tokio::time::timeout(PATIENCE, rig.proxy.withhold.withheld_at_least(lost + n))
            .await
            .expect("the client never wrote its messages");
        rig.proxy.withhold.arm(NO_FRAME.0, NO_FRAME.1);
        let links = rig.proxy.count();
        rig.proxy.cut();
        rig.proxy.accepted(links + 1).await;
    }

    /// A rekey of the test's own, once none is running. Every message starts a rekey when it can
    /// (`SecrecyMode::BestEffort`), so an echo can start a round on the server that this end is
    /// still answering when the test asks; the SDK refuses a request made then (`None`, already
    /// in progress), so it is asked again once that round ends.
    async fn rekey_when_free(
        conn: &CitadelClientServerConnection<StackedRatchet>,
    ) -> Result<u32, NetworkError> {
        let free = async {
            loop {
                if let Some(version) = conn.rekey().await? {
                    return Ok(version);
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(PATIENCE, free)
            .await
            .expect("a rekey never became free")
    }

    #[citadel_io::tokio::test(flavor = "multi_thread")]
    async fn a_hundred_lost_messages_arrive_once_and_in_order_across_two_cuts() {
        run(localhost_link_policy(), |mut conn, rig| async move {
            let (mut tx, mut rx) = conn.take_channel().unwrap().split();
            let mut lost = 0;
            for round in 0..2 {
                rig.proxy.withhold.arm(GROUP_HEADER.0, GROUP_HEADER.1);
                let sent: Vec<String> = (0..ROUND).map(|i| format!("r{round}m{i}")).collect();
                for msg in &sent {
                    tx.send(SecBuffer::from(msg.as_bytes())).await?;
                }
                lose_then_cut(&rig, lost, ROUND).await;
                lost += ROUND;
                for msg in &sent {
                    let echo = tokio::time::timeout(PATIENCE, rx.next()).await;
                    let echo = echo.unwrap_or_else(|_| panic!("no echo of {msg}"));
                    let echo = echo.expect("the channel ended");
                    assert_eq!(
                        String::from_utf8_lossy(echo.as_ref()),
                        msg.as_str(),
                        "a message arrived twice, early, or not at all"
                    );
                }
            }
            // Nothing extra follows: the next echo is the next message.
            tx.send(SecBuffer::from(&b"after"[..])).await?;
            let echo = tokio::time::timeout(PATIENCE, rx.next()).await;
            assert_eq!(
                echo.expect("no echo of after")
                    .expect("the channel ended")
                    .as_ref(),
                b"after"
            );
            conn.shutdown_kernel().await
        })
        .await;
    }

    #[citadel_io::tokio::test(flavor = "multi_thread")]
    async fn a_rekey_frame_lost_with_its_link_lands_on_both_ends() {
        run(localhost_link_policy(), |mut conn, rig| async move {
            let (mut tx, mut rx) = conn.take_channel().unwrap().split();
            let mut echoed = async |msg: &'static [u8]| -> Result<(), NetworkError> {
                tx.send(SecBuffer::from(msg)).await?;
                let echo = tokio::time::timeout(PATIENCE, rx.next()).await;
                let echo = echo.unwrap_or_else(|_| panic!("no echo of {msg:?}"));
                assert_eq!(echo.expect("the channel ended").as_ref(), msg);
                Ok(())
            };
            echoed(b"before").await?;
            // The rekeys "before" and its echo started end first: the round below must be the
            // test's own, or the request is refused as already in progress.
            let settled = rekey_when_free(&conn).await?;

            // The rekey's first frame dies with the link; the rekey finishes only if it is sent
            // again over the healed one.
            rig.proxy.withhold.arm(GROUP_HEADER.0, GROUP_HEADER.1);
            let (version, ()) = futures::join!(
                async { tokio::time::timeout(PATIENCE, conn.rekey()).await },
                lose_then_cut(&rig, 0, 1)
            );
            let version = version
                .expect("the rekey never finished")?
                .expect("the rekey reported no version");
            assert!(version > settled, "the cut round did not move the key on");
            echoed(b"after the rekey").await?;

            // Both ends moved to `version`: a later round starts from it on both, and what it
            // seals opens on the other end. The echo above may have started rounds of its own,
            // so the next free round is later than `version`, not necessarily the next one.
            let next = rekey_when_free(&conn).await?;
            assert!(
                next > version,
                "the second rekey did not move past the first"
            );
            echoed(b"after the second rekey").await?;
            conn.shutdown_kernel().await
        })
        .await;
    }
}
