#![cfg(not(target_family = "wasm"))]
//! Two devices of one account are signed in at once (`docs/MULTI-DEVICE-SESSIONS.md` in the
//! workspace). Device 1 signs in with its password and names no device, exactly as a 0.12.9
//! client does; device 2 signs in with its enrolment. Neither displaces the other, each keeps its
//! own session crypto, and a revocation ends only the revoked device's session.

#[cfg(all(test, feature = "localhost-testing"))]
mod tests {
    use crate::common::devices::*;
    use crate::common::pq::*;
    use crate::common::recovery::with_phrase;
    use citadel_io::tokio;
    use citadel_sdk::prelude::*;
    use std::time::Duration;

    const ROUNDS: usize = 8;

    async fn rekeys(
        conn: &CitadelClientServerConnection<StackedRatchet>,
    ) -> Result<(), NetworkError> {
        for _ in 0..ROUNDS {
            assert!(conn.rekey().await?.is_some(), "a rekey was not applied");
        }
        // A request answered after the rekeys: the session's crypto still opens both ways.
        assert_eq!(conn.list_devices().await?.len(), 2);
        Ok(())
    }

    /// Control: have `StateContainer::admitted_session_crypto` install the bundle on the
    /// account's shared crypto and return `cnac.get_session_crypto().clone()`, as before → the two
    /// sessions share one toolset and a rekey times out.
    #[citadel_io::tokio::test(flavor = "multi_thread")]
    async fn both_devices_rekey_side_by_side() {
        citadel_logging::setup_log();
        let (server, addr, _) = server(pq_settings(), Some(poisoned_argon()), None);
        let user = username("pair");
        let (server, device_b) = with_device(server);
        run(server, move |remote_a, _| async move {
            let _ = with_phrase(&remote_a, addr, &user).await?;
            let conn_a = login(&remote_a, &user, PASSWORD).await?;
            assert_eq!(
                conn_a.device,
                device(1).0,
                "a login naming no device is device 1's"
            );
            let grant = grant_for(&conn_a, 2).await?;
            let remote_b = device_b.await.unwrap();
            let enrolled = enrol(&remote_b, addr, enrolment(&user, grant, 2)).await?;
            let conn_b = as_device(&remote_b, &user, enrolled.device).await?;
            assert_eq!(conn_b.device, device(2).0);
            assert_eq!(conn_a.cid, conn_b.cid);

            let (a, b) = tokio::join!(rekeys(&conn_a), rekeys(&conn_b));
            a?;
            b?;
            conn_b.disconnect().await?;
            // Device 2 leaving is not the account leaving: device 1 carries on.
            rekeys(&conn_a).await?;
            conn_a.shutdown_kernel().await
        })
        .await;
    }

    /// Control: make `DevicesToEnd::These` cover every device (`session_end_devices`) → device
    /// 2's session ends with device 1's and its rekey is refused as not an active session.
    #[citadel_io::tokio::test(flavor = "multi_thread")]
    async fn a_revocation_ends_only_the_revoked_devices_session() {
        citadel_logging::setup_log();
        let (server, addr, _) = server(pq_settings(), Some(poisoned_argon()), None);
        let user = username("revk");
        let (server, device_b) = with_device(server);
        run(server, move |remote_a, mut events| async move {
            let _ = with_phrase(&remote_a, addr, &user).await?;
            let conn_a = login(&remote_a, &user, PASSWORD).await?;
            let grant = grant_for(&conn_a, 2).await?;
            let remote_b = device_b.await.unwrap();
            let enrolled = enrol(&remote_b, addr, enrolment(&user, grant, 2)).await?;
            let conn_b = as_device(&remote_b, &user, enrolled.device).await?;

            let key = identity().public_key();
            let removed = conn_b
                .publish_revocations(key, revoking(1, vec![device(1).0]))
                .await?;
            assert_eq!(removed, vec![device(1).0]);
            let ended = async {
                while let Some(event) = events.recv().await {
                    if let NodeResult::Disconnect(dc) = event {
                        if dc.cid_opt == Some(conn_a.cid) {
                            return;
                        }
                    }
                }
                panic!("the event stream closed");
            };
            let deadline = Duration::from_secs(30);
            assert!(
                tokio::time::timeout(deadline, ended).await.is_ok(),
                "the revoked device's session survived"
            );
            for _ in 0..ROUNDS {
                assert!(conn_b.rekey().await?.is_some());
            }
            assert_eq!(conn_b.list_devices().await?.len(), 1);
            refused(
                login(&remote_a, &user, PASSWORD).await,
                "the revoked device 1",
            );
            // Device 1's node ends the test; device 2's runs until then.
            remote_a.shutdown().await
        })
        .await;
    }
}
