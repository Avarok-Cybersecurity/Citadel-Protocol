#![cfg(not(target_family = "wasm"))]
//! Per-device bundles, end to end: a signed-in device obtains a grant, a new device enrols with
//! it and signs in with no password and no phrase while the first device stays enrolled; every
//! reused, forged or misbound grant is refused; a published revocation removes a device; an older
//! list is refused; a device withdraws itself, and only itself.

#[cfg(all(test, feature = "localhost-testing"))]
mod tests {
    use crate::common::devices::*;
    use crate::common::pq::*;
    use crate::common::recovery::with_phrase;
    use citadel_io::{tokio, ErrorCode};
    use citadel_sdk::prelude::*;

    async fn signing_key(remote: &NodeRemote<StackedRatchet>, cid: u64) -> Vec<u8> {
        let held = remote.account_manager().p2p_signing_key(cid).await;
        held.unwrap().expect("a client's own account").public_key()
    }

    /// Control: drop `set_p2p_signing_key` from `AccountManager::replace_p2p_signing_key` → the
    /// enrolled device still reads its own key and this test fails. An account this node does
    /// not hold is refused.
    #[citadel_io::tokio::test(flavor = "multi_thread")]
    async fn a_handover_replaces_the_signing_key_and_saves_it() {
        citadel_logging::setup_log();
        let (server, addr, _) = server(pq_settings(), Some(poisoned_argon()), None);
        let user = username("hand");
        let (server, device_b) = with_device(server);
        run(server, move |remote_a, _| async move {
            let _ = with_phrase(&remote_a, addr, &user).await?;
            let conn_a = login(&remote_a, &user, PASSWORD).await?;
            let grant = grant_for(&conn_a, 2).await?;
            let remote_b = device_b.await.unwrap();
            let cid = enrol(&remote_b, addr, enrolment(&user, grant, 2))
                .await?
                .cid;

            let accounts = remote_b.account_manager();
            accounts.replace_p2p_signing_key(cid, identity()).await?;
            assert_eq!(signing_key(&remote_b, cid).await, identity().public_key());
            assert!(accounts
                .replace_p2p_signing_key(cid.wrapping_add(1), identity())
                .await
                .is_err());
            conn_a.shutdown_kernel().await
        })
        .await;
    }

    /// Controls: install `cnac.get_static_auxiliary_ratchet()` in `admit_authenticated_login`
    /// instead of the matched bundle, or try only the session crypto's bundle in `validate_syn`
    /// → device 2 cannot sign in. Drop the `sealed_under` check in `pq_sign_in::device` → device
    /// 1 signs in with device 2's key. Pass `None` for the signing key in `enrol::client::on_done`
    /// → device 2 signs with a key its certificate does not name.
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
            assert_eq!(
                signing_key(&remote_b, enrolled.cid).await,
                device(2).1.public_key(),
                "device 2 signs P2P with the key its certificate names"
            );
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

    /// Controls: take the device from a request field instead of `session_key()` in
    /// `pq_sign_in::devices` (sending device 1's id) → device 1 is removed; drop the
    /// `sign_in_ek` check in `DeviceRoster::withdraw` → device 1 withdraws; drop its `remove`
    /// → device 2 still signs in.
    #[citadel_io::tokio::test(flavor = "multi_thread")]
    async fn a_device_withdraws_itself_and_only_itself() {
        citadel_logging::setup_log();
        let (server, addr, _) = server(pq_settings(), Some(poisoned_argon()), None);
        let user = username("withdraw");
        let (server, device_b) = with_device(server);
        run(server, move |remote_a, _| async move {
            let _ = with_phrase(&remote_a, addr, &user).await?;
            let conn_a = login(&remote_a, &user, PASSWORD).await?;
            let remote_b = device_b.await.unwrap();
            let grant = grant_for(&conn_a, 2).await?;
            let enrolled = enrol(&remote_b, addr, enrolment(&user, grant, 2)).await?;
            let code = ErrorCode::DeviceWithdrawRefused;
            refused_as(
                conn_a.withdraw_this_device().await,
                code,
                "the first device",
            );

            let conn_b = as_device(&remote_b, &user, enrolled.device.clone()).await?;
            assert_eq!(conn_b.withdraw_this_device().await?, device(2).0);
            let ids: Vec<_> = conn_a
                .list_devices()
                .await?
                .iter()
                .map(|d| d.device_id)
                .collect();
            assert_eq!(ids, vec![device(1).0], "device 1 stays");
            refused_as(
                conn_b.withdraw_this_device().await,
                code,
                "a second withdrawal",
            );
            conn_b.disconnect().await?;
            refused(
                as_device(&remote_b, &user, enrolled.device).await,
                "a withdrawn device",
            );
            conn_a.shutdown_kernel().await
        })
        .await;
    }
}
