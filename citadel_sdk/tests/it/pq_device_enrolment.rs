#![cfg(not(target_family = "wasm"))]
//! Per-device bundles, end to end: a signed-in device obtains a grant, a new device enrols with
//! it and signs in with no password and no phrase while the first device stays enrolled; every
//! reused, forged or misbound grant is refused; a published revocation removes a device; an older
//! list is refused.

#[cfg(all(test, feature = "localhost-testing"))]
mod tests {
    use crate::common::devices::*;
    use crate::common::pq::*;
    use crate::common::recovery::with_phrase;
    use citadel_io::{tokio, ErrorCode};
    use citadel_sdk::prelude::*;

    /// Controls: install `cnac.get_static_auxiliary_ratchet()` in `admit_authenticated_login`
    /// instead of the matched bundle, or try only the session crypto's bundle in `validate_syn`
    /// → device 2 cannot sign in. Drop the `sealed_under` check in `pq_sign_in::device` → device
    /// 1 signs in with device 2's key.
    #[citadel_io::tokio::test(flavor = "multi_thread")]
    async fn a_second_device_enrols_and_signs_in_with_no_password() {
        citadel_logging::setup_log();
        let (server, addr, _) = server(pq_settings(), Some(poisoned_argon()), None);
        let user = username("dev");
        let (server, device_b) = with_device(server);
        run(server, move |remote_a, _| async move {
            let _ = with_phrase(&remote_a, addr, &user).await?;
            let conn_a = login(&remote_a, &user, PASSWORD).await?;
            let grant = grant_for(&conn_a, 2).await?;
            let remote_b = device_b.await.unwrap();

            let enrolled = enrol(&remote_b, addr, enrolment(&user, grant, 2)).await?;
            assert_eq!(enrolled.cid, conn_a.cid);
            // The enrolment touched no session: device 1's is still live.
            assert!(conn_a.rekey().await?.is_some());
            let listed = conn_a.list_devices().await?;
            let ids: Vec<_> = listed.iter().map(|d| d.device_id).collect();
            assert_eq!(ids, vec![device(1).0, device(2).0]);
            conn_a.disconnect().await?;

            // Device 2: no password, no phrase.
            let stored = enrolled.device.to_bytes();
            let key = DeviceSignIn::from_bytes(&stored)?;
            let conn_b = as_device(&remote_b, &user, key.clone()).await?;
            assert!(conn_b.rekey().await?.is_some());
            assert_eq!(conn_b.list_devices().await?.len(), 2, "not a full session");
            conn_b.disconnect().await?;

            // Device 1 still signs in with its password, and cannot use device 2's key.
            refused(
                as_device(&remote_a, &user, key).await,
                "device 2's key on device 1",
            );
            let again = login(&remote_a, &user, PASSWORD).await?;
            again.shutdown_kernel().await
        })
        .await;
    }

    /// Controls: drop the secret, key or device comparison from `PendingEnrolment::admits`, or the
    /// signature check from `enrol::server::on_start` → its case enrols.
    #[citadel_io::tokio::test(flavor = "multi_thread")]
    async fn a_reused_forged_or_misbound_grant_is_refused() {
        citadel_logging::setup_log();
        let (server, addr, _) = server(pq_settings(), Some(poisoned_argon()), None);
        let user = username("grant");
        let (server, device_b) = with_device(server);
        run(server, move |remote_a, _| async move {
            let _ = with_phrase(&remote_a, addr, &user).await?;
            let conn_a = login(&remote_a, &user, PASSWORD).await?;
            let remote_b = device_b.await.unwrap();
            let code = ErrorCode::DeviceEnrolmentRefused;

            let mut forged = grant_for(&conn_a, 2).await?;
            forged.secret[0] ^= 1;
            refused_as(
                enrol(&remote_b, addr, enrolment(&user, forged, 2)).await,
                code,
                "a forged secret",
            );

            let grant = grant_for(&conn_a, 3).await?;
            let mut other_key = enrolment(&user, grant, 3);
            other_key.device_key = device(9).1;
            refused_as(
                enrol(&remote_b, addr, other_key).await,
                code,
                "another device key",
            );

            let grant = grant_for(&conn_a, 4).await?;
            let mut other_id = enrolment(&user, grant, 4);
            other_id.device_id = device(9).0;
            refused_as(
                enrol(&remote_b, addr, other_id).await,
                code,
                "another device id",
            );

            let grant = grant_for(&conn_a, 5).await?;
            let _ = enrol(&remote_b, addr, enrolment(&user, grant.clone(), 5)).await?;
            refused_as(
                enrol(&remote_b, addr, enrolment(&user, grant, 5)).await,
                code,
                "a spent grant",
            );
            assert_eq!(conn_a.list_devices().await?.len(), 2);
            conn_a.shutdown_kernel().await
        })
        .await;
    }

    /// Controls: drop the roster `retain` in `DeviceRoster::publish` → device 2 still signs in;
    /// drop its epoch check → the older list is kept.
    #[citadel_io::tokio::test(flavor = "multi_thread")]
    async fn a_revoked_device_no_longer_signs_in_and_an_older_list_is_refused() {
        citadel_logging::setup_log();
        let (server, addr, _) = server(pq_settings(), Some(poisoned_argon()), None);
        let user = username("revoke");
        let (server, device_b) = with_device(server);
        run(server, move |remote_a, _| async move {
            let _ = with_phrase(&remote_a, addr, &user).await?;
            let conn_a = login(&remote_a, &user, PASSWORD).await?;
            let remote_b = device_b.await.unwrap();
            let grant = grant_for(&conn_a, 2).await?;
            let enrolled = enrol(&remote_b, addr, enrolment(&user, grant, 2)).await?;

            let key = identity().public_key();
            let removed = conn_a
                .publish_revocations(key.clone(), revoking(2, vec![device(2).0]))
                .await?;
            assert_eq!(removed, vec![device(2).0]);
            let older = conn_a.publish_revocations(key, revoking(1, vec![])).await;
            refused_as(older, ErrorCode::DeviceRevocationsRefused, "an older list");
            conn_a.disconnect().await?;

            refused(
                as_device(&remote_b, &user, enrolled.device).await,
                "a revoked device",
            );
            let back = login(&remote_a, &user, PASSWORD).await?;
            back.shutdown_kernel().await
        })
        .await;
    }
}
