//! A file transfer completes while messages keep rekeying the connection it rides.
//!
//! A transfer is sealed under the ratchet that was latest when it started, and every packet of
//! it carries that version. Each message sent beside it may start a rekey, and each end keeps
//! only a window of versions: once the transfer's version left it, both ends dropped the
//! transfer's packets for want of a key, and the transfer never finished (64 MiB with a message
//! every 10 ms hung; the same file alone took 2 s). Here messages go out every millisecond for
//! as long as the transfer runs, and the transfer must complete.
#![cfg(not(target_family = "wasm"))]

#[cfg(all(test, feature = "localhost-testing"))]
mod tests {
    use citadel_crypt::scramble::streaming_crypt_scrambler::BytesSource;
    use citadel_io::tokio;
    use citadel_sdk::prefabs::client::peer_connection::PeerConnectionKernel;
    use citadel_sdk::prefabs::client::DefaultServerConnectionSettingsBuilder;
    use citadel_sdk::prelude::*;
    use citadel_sdk::test_common::{server_info, wait_for_peers, TestBarrier};
    use citadel_types::crypto::{EncryptionAlgorithm, KemAlgorithm, SecrecyMode};
    use futures::stream::FuturesUnordered;
    use futures::{SinkExt, StreamExt, TryStreamExt};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use uuid::Uuid;

    /// Large enough that the transfer outlasts the window of versions each end keeps while
    /// messages rekey beside it; it hung every run before its key was pinned.
    const FILE_BYTES: usize = 16 * 1024 * 1024;
    const GROUP_BYTES: usize = 256 * 1024;
    const MESSAGE_EVERY: Duration = Duration::from_millis(1);
    /// A hang guard, not a latency assertion: the transfer takes seconds in a debug build.
    const TRANSFER_WITHIN: Duration = Duration::from_secs(120);

    #[tokio::test(flavor = "multi_thread")]
    async fn a_transfer_completes_while_messages_rekey_its_connection() {
        citadel_logging::setup_log();
        TestBarrier::setup(2);
        let finished = Arc::new(AtomicUsize::new(0));
        let messages = Arc::new(AtomicUsize::new(0));
        let security = SessionSecuritySettingsBuilder::default()
            .with_secrecy_mode(SecrecyMode::BestEffort)
            .with_crypto_params(KemAlgorithm::MlKem768Fips203 + EncryptionAlgorithm::AES_GCM_256)
            .build()
            .unwrap();
        let (server, server_addr) = server_info::<StackedRatchet>();
        let uuids = [Uuid::new_v4(), Uuid::new_v4()];
        let kernels = FuturesUnordered::new();
        for me in 0..2 {
            let setup = PeerConnectionSetupAggregator::default()
                .with_peer_custom(uuids[1 - me])
                .ensure_registered()
                .with_udp_mode(UdpMode::Disabled)
                .with_session_security_settings(security)
                .add();
            let settings = DefaultServerConnectionSettingsBuilder::transient_with_id(
                server_addr,
                uuids[me],
                CertVerification::SelfSignedAccepted,
            )
            .with_udp_mode(UdpMode::Disabled)
            .with_session_security_settings(security)
            .build()
            .unwrap();
            let (finished, messages) = (finished.clone(), messages.clone());
            let kernel =
                PeerConnectionKernel::new(settings, setup, move |mut results, remote| async move {
                    let receiver = me == 0;
                    let mut conn = results.recv().await.unwrap()?;
                    let mut offers = conn.get_incoming_file_transfer_handle()?;
                    let (mut tx, mut rx) = conn.channel.split();
                    wait_for_peers().await;
                    if receiver {
                        let reading = async {
                            while rx.next().await.is_some() {
                                messages.fetch_add(1, Ordering::Relaxed);
                            }
                        };
                        let receiving = async {
                            let mut offer = offers.recv().await.expect("no offer arrived");
                            offer.accept()?;
                            while let Some(status) = offer.next().await {
                                match status {
                                    ObjectTransferStatus::ReceptionComplete => return Ok(()),
                                    ObjectTransferStatus::Fail(err) => {
                                        return Err(NetworkError::msg(err))
                                    }
                                    ObjectTransferStatus::Failed(err) => {
                                        return Err(NetworkError::msg(format!("{err:?}")))
                                    }
                                    _ => {}
                                }
                            }
                            Err(NetworkError::msg("the transfer ended incomplete"))
                        };
                        tokio::select! {
                            result = tokio::time::timeout(TRANSFER_WITHIN, receiving) => {
                                result.expect("the transfer hung while messages rekeyed")?
                            }
                            _ = reading => panic!("the channel ended during the transfer"),
                        }
                    } else {
                        let source = BytesSource {
                            inner: Some(vec![0xCD; FILE_BYTES].into()),
                        };
                        let sending = conn.remote.send_file_with_custom_opts(
                            source,
                            GROUP_BYTES,
                            TransferType::FileTransfer,
                        );
                        let messaging = async {
                            loop {
                                tx.send(vec![1u8; 32]).await?;
                                tokio::time::sleep(MESSAGE_EVERY).await;
                            }
                            #[allow(unreachable_code)]
                            Ok::<(), NetworkError>(())
                        };
                        tokio::select! {
                            result = tokio::time::timeout(TRANSFER_WITHIN, sending) => {
                                result.expect("the transfer hung while messages rekeyed")?
                            }
                            result = messaging => result?,
                        }
                    }
                    finished.fetch_add(1, Ordering::SeqCst);
                    wait_for_peers().await;
                    remote.shutdown_kernel().await
                });
            let client = citadel_sdk::test_common::node_builder()
                .with_link_manager(LinkManagerMode::Legacy)
                .with_stun_servers(citadel_sdk::test_common::LOCALHOST_STUN_SERVERS)
                .with_direct_path(citadel_sdk::prelude::DirectPathPolicy::CONSERVATIVE)
                .with_max_security_level(citadel_sdk::test_common::localhost_max_security_level())
                .build(kernel)
                .unwrap();
            kernels.push(async move { client.await.map(|_| ()) });
        }
        let clients = Box::pin(async move { kernels.try_collect::<()>().await.map(|_| ()) });
        let result = tokio::time::timeout(
            TRANSFER_WITHIN * 2,
            futures::future::try_select(server, clients),
        )
        .await;
        assert!(result.expect("test timed out").is_ok());
        assert_eq!(finished.load(Ordering::SeqCst), 2);
        assert!(
            messages.load(Ordering::Relaxed) > 0,
            "no message was delivered beside the transfer"
        );
    }
}
