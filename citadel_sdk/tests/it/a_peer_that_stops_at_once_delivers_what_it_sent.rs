//! A peer that stops the moment its last send returns still delivers everything it sent.
//!
//! `send` resolves once the session has accepted a message, not once it is on the wire. A stop
//! that followed at once refused, to a kernel already shutting down, every message the session
//! had not yet written, and dropped the stream's writer with frames still queued: the peer saw
//! the start of the conversation and nothing after it, and the sender was never told. Under load
//! that is how `reconnection_p2p_one_c2s` lost one direction after a reconnect (#414). Here the
//! stop races a burst large enough that, without the drain, part of it is always still queued.
#![cfg(not(target_family = "wasm"))]

#[cfg(all(test, feature = "localhost-testing"))]
mod tests {
    use citadel_io::tokio;
    use citadel_sdk::prefabs::client::peer_connection::PeerConnectionKernel;
    use citadel_sdk::prefabs::client::DefaultServerConnectionSettingsBuilder;
    use citadel_sdk::prelude::*;
    use citadel_sdk::test_common::server_info;
    use futures::stream::FuturesUnordered;
    use futures::{StreamExt, TryStreamExt};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use uuid::Uuid;

    /// Enough that an unloaded sender's session still holds part of the burst when it stops.
    const SENT: u32 = 200;
    const BODY: usize = 1024;

    fn message(seq: u32) -> Vec<u8> {
        let mut out = seq.to_be_bytes().to_vec();
        out.resize(BODY, 0);
        out
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_peer_that_stops_at_once_delivers_what_it_sent() {
        citadel_logging::setup_log();
        let (server, server_addr) = server_info::<StackedRatchet>();
        let uuids = [Uuid::new_v4(), Uuid::new_v4()];
        let received = Arc::new(AtomicU32::new(0));
        let kernels = FuturesUnordered::new();
        for me in 0..2usize {
            let settings = DefaultServerConnectionSettingsBuilder::transient_with_id(
                server_addr,
                uuids[me],
                CertVerification::SelfSignedAccepted,
            )
            .build()
            .unwrap();
            let setup = PeerConnectionSetupAggregator::default()
                .with_peer_custom(uuids[1 - me])
                .ensure_registered()
                .with_udp_mode(UdpMode::Disabled);
            let received = received.clone();
            let kernel = PeerConnectionKernel::new(
                settings,
                setup.add(),
                move |mut results, remote| async move {
                    let conn = results.recv().await.unwrap()?;
                    let (mut tx, mut rx) = conn.channel.split();
                    if me == 0 {
                        for seq in 0..SENT {
                            tx.send(message(seq)).await?;
                        }
                        // No wait of any kind: the stop follows the last accepted send.
                    } else {
                        // Ends early only if the channel closes with messages missing.
                        while let Some(msg) = rx.next().await {
                            let seq = u32::from_be_bytes(msg.as_ref()[..4].try_into().unwrap());
                            assert_eq!(seq, received.load(Ordering::SeqCst), "out of order");
                            if received.fetch_add(1, Ordering::SeqCst) + 1 == SENT {
                                break;
                            }
                        }
                    }
                    drop(tx);
                    remote.shutdown_kernel().await
                },
            );
            let client = citadel_sdk::test_common::node_builder()
                .with_link_manager(citadel_sdk::test_common::link_mode())
                .with_direct_path(citadel_sdk::prelude::DirectPathPolicy::CONSERVATIVE)
                .with_stun_servers(citadel_sdk::test_common::LOCALHOST_STUN_SERVERS)
                .with_max_security_level(citadel_sdk::test_common::localhost_max_security_level())
                .build(kernel)
                .unwrap();
            kernels.push(async move { client.await.map(|_| ()) });
        }
        let clients = Box::pin(async move { kernels.try_collect::<()>().await });
        // A hang guard, not a latency assertion.
        let result = tokio::time::timeout(
            Duration::from_secs(120),
            futures::future::try_select(server, clients),
        )
        .await
        .unwrap_or_else(|_| {
            let got = received.load(Ordering::SeqCst);
            panic!("test timed out with {got} of {SENT} received")
        });
        assert!(result.is_ok());
        assert_eq!(
            received.load(Ordering::SeqCst),
            SENT,
            "the stop lost messages the sender's session had accepted"
        );
    }
}
