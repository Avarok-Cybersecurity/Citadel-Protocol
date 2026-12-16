//! A P2P channel read and written as a byte stream (`PeerByteStream`).
//!
//! - 8 MiB, written in odd-sized writes and read in odd-sized reads, crosses to the peer and is
//!   echoed back by `tokio::io::copy` between the peer's split halves, both directions at once;
//!   every read and write size misses the chunk length, so reads span message boundaries and
//!   take parts of messages. Then the writer drops its stream, which the echoing peer's copy
//!   reads as a clean end of file.
//! - A peer that closes the connection for a stated reason ends the stream with an error, not a
//!   clean end, once every byte it sent has been read.
#![cfg(not(target_family = "wasm"))]

#[cfg(all(test, feature = "localhost-testing"))]
mod tests {
    use crate::byte_stream::{assert_same, payload, read_in, write_in, CHUNK, READS, WRITES};
    use crate::dials::DEADLINE;
    use crate::group::{register_connect_and_befriend, Events};
    use crate::lane::{hello, open_link, run_pair};
    use citadel_io::tokio;
    use citadel_io::tokio::io::AsyncReadExt;
    use citadel_sdk::citadel_negotiation::{RenegotiationReason, SettingId};
    use citadel_sdk::prelude::*;
    use citadel_sdk::test_common::wait_for_peers;
    use std::net::SocketAddr;

    const LEN: usize = 8 * 1024 * 1024;

    const REASON: DisconnectReason = DisconnectReason::Renegotiation {
        setting: SettingId::KEY_PROFILE,
        reason: RenegotiationReason::ApplyFailed(SettingId::KEY_PROFILE),
    };

    /// Signs in, befriends the peer and opens a P2P channel to it; the sign-in is what the end
    /// shuts down when it is done.
    async fn channel_to_peer(
        remote: &NodeRemote<StackedRatchet>,
        events: &mut Events,
        addr: SocketAddr,
        me: &str,
        peer: &str,
    ) -> Result<
        (
            CitadelClientServerConnection<StackedRatchet>,
            PeerChannel<StackedRatchet>,
        ),
        NetworkError,
    > {
        let conn = register_connect_and_befriend(remote, addr, me, peer).await?;
        let target = conn.find_target(conn.cid, peer.to_string()).await?;
        wait_for_peers().await;
        let channel = open_link(remote, &target, events, me, SecurityLevel::Standard).await?;
        Ok((conn, channel))
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn eight_mib_round_trip_through_split_halves_then_a_clean_end() {
        run_pair(|remote, mut events, addr, me, peer| async move {
            let (conn, channel) = channel_to_peer(&remote, &mut events, addr, &me, &peer).await?;
            let (mut rd, mut wr) = PeerByteStream::new(channel, CHUNK)?.into_split();
            if me.starts_with("a_") {
                let data = payload(LEN);
                let (written, echoed) = tokio::join!(
                    write_in(&mut wr, &data, WRITES),
                    read_in(&mut rd, LEN, READS)
                );
                written?;
                assert_same(&echoed?, &data);
                // Both halves dropped: the connection closes, which the peer reads as the end.
                drop((rd, wr));
                wait_for_peers().await;
            } else {
                let copied = tokio::io::copy(&mut rd, &mut wr).await?;
                assert_eq!(copied, LEN as u64, "the echo copied every byte, then ended");
                let mut more = [0u8; 1];
                assert_eq!(
                    rd.read(&mut more).await?,
                    0,
                    "the end reads as the end again"
                );
                wait_for_peers().await;
            }
            conn.shutdown_kernel().await
        })
        .await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_peer_that_closes_for_a_reason_ends_the_stream_with_an_error() {
        run_pair(|remote, mut events, addr, me, peer| async move {
            let (conn, mut channel) =
                channel_to_peer(&remote, &mut events, addr, &me, &peer).await?;
            let lane = channel.open_negotiation(hello(&[]))?;
            let mut stream = PeerByteStream::new(channel, CHUNK)?;
            let data = payload(300_007);
            if me.starts_with("a_") {
                write_in(&mut stream, &data, WRITES).await?;
                wait_for_peers().await; // the peer has read every byte
                lane.close_with_reason(REASON, DEADLINE).await?;
                wait_for_peers().await; // the peer has read the end
            } else {
                assert_same(&read_in(&mut stream, data.len(), READS).await?, &data);
                wait_for_peers().await;
                let mut more = [0u8; 16];
                let end = tokio::time::timeout(DEADLINE, stream.read(&mut more))
                    .await
                    .expect("the closed connection ends the stream");
                let err = end.expect_err("an end with a reason is not a clean end of file");
                assert_eq!(err.kind(), std::io::ErrorKind::ConnectionAborted, "{err}");
                wait_for_peers().await;
            }
            conn.shutdown_kernel().await
        })
        .await;
    }
}
