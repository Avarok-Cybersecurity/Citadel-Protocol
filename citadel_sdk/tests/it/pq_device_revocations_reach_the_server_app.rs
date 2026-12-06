#![cfg(not(target_family = "wasm"))]
//! What a published revocation tells the server app: the account's pinned identity key and kept
//! list, readable from the server's account manager (`published_device_identity`), and a
//! `NodeResult::DevicesRevoked` naming the devices the list removed, so whatever the app keeps
//! per device (a push target) goes with them.

#[cfg(all(test, feature = "localhost-testing"))]
mod tests {
    use crate::common::devices::*;
    use crate::common::group::Events;
    use crate::common::pq::*;
    use crate::common::recovery::with_phrase;
    use citadel_io::tokio;
    use citadel_sdk::prelude::*;
    use std::time::Duration;

    /// The first `DevicesRevoked` the server app receives.
    async fn revoked(events: &EventSlot) -> DevicesRevoked {
        let mut guard = events.lock().await;
        let events: &mut Events = guard.as_mut().expect("the server started");
        loop {
            let next = tokio::time::timeout(Duration::from_secs(10), events.recv()).await;
            match next
                .expect("DevicesRevoked within 10s")
                .expect("server kernel alive")
            {
                NodeResult::DevicesRevoked(revoked) => return revoked,
                _ => continue,
            }
        }
    }

    /// Controls: drop the `kernel_tx` send in `pq_sign_in::devices` → no `DevicesRevoked`
    /// arrives; make `published_device_identity` return `None` → the pinned key is not read back.
    #[citadel_io::tokio::test(flavor = "multi_thread")]
    async fn the_server_app_learns_the_identity_and_the_revoked_devices() {
        citadel_logging::setup_log();
        let (server, addr, slot, events) =
            server_watched(pq_settings(), Some(poisoned_argon()), None);
        let user = username("revoked_app");
        let (server, device_b) = with_device(server);
        run(server, move |remote_a, _| async move {
            let _ = with_phrase(&remote_a, addr, &user).await?;
            let conn_a = login(&remote_a, &user, PASSWORD).await?;
            let remote_b = device_b.await.unwrap();
            let grant = grant_for(&conn_a, 2).await?;
            let _ = enrol(&remote_b, addr, enrolment(&user, grant, 2)).await?;

            let server_remote = slot.lock().await.clone().expect("the server started");
            let before = server_remote
                .account_manager()
                .published_device_identity(conn_a.cid)
                .await?;
            assert_eq!(before, None, "nothing published yet");

            let key = identity().public_key();
            let list = revoking(2, vec![device(2).0]);
            let _ = conn_a
                .publish_revocations(key.clone(), list.clone())
                .await?;
            assert_eq!(
                revoked(&events).await,
                DevicesRevoked {
                    cid: conn_a.cid,
                    devices: vec![device(2).0],
                }
            );
            let published = server_remote
                .account_manager()
                .published_device_identity(conn_a.cid)
                .await?
                .expect("the published identity");
            assert_eq!(published.identity_key, key);
            assert_eq!(published.list, list);
            conn_a.shutdown_kernel().await
        })
        .await;
    }
}
