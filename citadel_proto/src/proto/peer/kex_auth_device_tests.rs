//! Certified devices through the decision and the port: one identity across devices, revoked
//! devices refused, forged certificates refused, and pins of a device key moved to the identity
//! that certified it. Real ML-DSA-65 keys throughout.

use super::super::*;
use super::{checked, initiator_body, port, refused_with, Store, ALICE, BOB};
use citadel_io::ErrorCode;
use citadel_user::account_signing_key::AccountSigningKey;
use citadel_user::device_cert::{DeviceCertificate, RevocationList};

const PHONE: [u8; 16] = [7; 16];

fn identity() -> AccountSigningKey {
    AccountSigningKey::from_seed([1; 32])
}

fn phone_key() -> AccountSigningKey {
    AccountSigningKey::from_seed([2; 32])
}

fn cert_by(issuer: &AccountSigningKey, epoch: u64) -> DeviceCertificate {
    DeviceCertificate::issue(
        issuer,
        PHONE,
        phone_key().public_key(),
        1,
        epoch,
        Some([5; 32]),
    )
    .unwrap()
}

pub(super) fn list(epoch: u64, revoked: Vec<[u8; 16]>) -> RevocationList {
    RevocationList::issue(&identity(), epoch, revoked).unwrap()
}

/// The phone, certified by the identity, signing Alice's Stage0.
pub(super) fn phone_signs(revocations: Option<RevocationList>) -> KexAuth {
    KexAuth::sign_as_device(
        &phone_key(),
        identity().public_key(),
        cert_by(&identity(), 0),
        revocations,
        &initiator_body(),
    )
}

fn as_phone() -> Result<PeerKexIdentity, String> {
    Ok(PeerKexIdentity::Signed {
        identity_key: identity().public_key(),
        device: Some(PHONE),
    })
}

fn bob_pinning(key: Vec<u8>) -> (Arc<Store>, P2pKexIdentities) {
    let (store, bob) = port(Store::default());
    store.pin(ALICE, key);
    (store, bob)
}

/// Control: return `Judged::Changed` whenever `device` is `Some` in `judge` → this fails.
#[test]
fn a_certified_device_verifies_as_the_pinned_identity_with_no_change() {
    let (store, bob) = bob_pinning(identity().public_key());
    let verdict = checked(
        Some(&bob),
        BOB,
        ALICE,
        Some(&phone_signs(None)),
        &initiator_body(),
    );
    assert_eq!(verdict, as_phone());
    assert!(store.changes().is_empty(), "no key change is reported");
}

#[test]
fn a_certified_device_seen_first_pins_the_identity_not_the_device() {
    let (store, bob) = port(Store::default());
    let verdict = checked(
        Some(&bob),
        BOB,
        ALICE,
        Some(&phone_signs(None)),
        &initiator_body(),
    );
    assert_eq!(verdict, as_phone());
    assert_eq!(store.pinned_key(BOB, ALICE), Some(identity().public_key()));
}

#[test]
fn an_uncertified_device_is_reported_as_a_changed_key() {
    let (store, bob) = bob_pinning(identity().public_key());
    let auth = KexAuth::sign_with(&phone_key(), None, &initiator_body());
    let verdict = checked(Some(&bob), BOB, ALICE, Some(&auth), &initiator_body());
    refused_with(verdict, ErrorCode::P2pKexPeerKeyChanged);
    assert_eq!(store.changes(), vec![(ALICE, phone_key().public_key())]);
}

/// A certificate another identity made, presented under the pinned identity.
#[test]
fn a_forged_certificate_is_refused_and_pins_nothing() {
    let (store, bob) = port(Store::default());
    let forger = AccountSigningKey::from_seed([9; 32]);
    let mut auth = phone_signs(None);
    auth.device = Some(cert_by(&forger, 0));
    let verdict = checked(Some(&bob), BOB, ALICE, Some(&auth), &initiator_body());
    refused_with(verdict, ErrorCode::P2pKexSignatureInvalid);
    assert!(store.pins.lock().unwrap().is_empty() && store.changes().is_empty());
}

/// Control: drop both binding digests from `device_transcript_message` → the phone's signature
/// verifies under the forger's own certificate for the phone's key, and this fails. (Either
/// digest alone binds: the certificate's signature covers the identity key.)
#[test]
fn a_device_signature_cannot_be_moved_under_another_identity() {
    let forger = AccountSigningKey::from_seed([9; 32]);
    let mut auth = phone_signs(None);
    auth.identity_key = forger.public_key();
    auth.device = Some(cert_by(&forger, 0));
    assert!(verify(&auth, &initiator_body()).is_err());
}

/// Control: skip the `list.revokes(&device)` check in `judge` → the revoked phone verifies.
#[test]
fn a_revoked_device_is_refused_by_a_peer_that_knows_the_list() {
    let (store, bob) = bob_pinning(identity().public_key());
    let _ = store
        .lists
        .lock()
        .unwrap()
        .insert(ALICE, list(2, vec![PHONE]));
    let verdict = checked(
        Some(&bob),
        BOB,
        ALICE,
        Some(&phone_signs(None)),
        &initiator_body(),
    );
    refused_with(verdict, ErrorCode::P2pKexDeviceRevoked);
}

#[test]
fn a_list_a_stage_carries_is_kept_and_revokes() {
    let (store, bob) = bob_pinning(identity().public_key());
    let auth = phone_signs(Some(list(3, vec![PHONE])));
    let verdict = checked(Some(&bob), BOB, ALICE, Some(&auth), &initiator_body());
    refused_with(verdict, ErrorCode::P2pKexDeviceRevoked);
    assert_eq!(store.revocations(BOB, ALICE), Some(list(3, vec![PHONE])));
}

/// A relay replays an older list that predates the revocation: the newer one stands.
#[test]
fn an_older_list_does_not_undo_a_revocation() {
    let (store, bob) = bob_pinning(identity().public_key());
    let _ = store
        .lists
        .lock()
        .unwrap()
        .insert(ALICE, list(2, vec![PHONE]));
    let auth = phone_signs(Some(list(1, vec![])));
    let verdict = checked(Some(&bob), BOB, ALICE, Some(&auth), &initiator_body());
    refused_with(verdict, ErrorCode::P2pKexDeviceRevoked);
}

#[test]
fn a_list_the_identity_did_not_make_is_refused() {
    let (_, bob) = bob_pinning(identity().public_key());
    let mut forged = list(5, vec![]);
    forged.revoked.push([8; 16]);
    let verdict = checked(
        Some(&bob),
        BOB,
        ALICE,
        Some(&phone_signs(Some(forged))),
        &initiator_body(),
    );
    refused_with(verdict, ErrorCode::P2pKexRevocationsInvalid);
}

#[test]
fn the_identity_signing_itself_is_never_revoked() {
    let (_, bob) = bob_pinning(identity().public_key());
    let auth = KexAuth::sign_with(&identity(), Some(list(2, vec![PHONE])), &initiator_body());
    let verdict = checked(Some(&bob), BOB, ALICE, Some(&auth), &initiator_body());
    assert_eq!(
        verdict,
        Ok(PeerKexIdentity::Signed {
            identity_key: identity().public_key(),
            device: None
        })
    );
}

/// Bob pinned the phone's own key from before certificates; the phone now presents the
/// identity's certificate for that same key. Control: drop the `migrates_from` case in `judge`
/// → this is refused as a changed key.
#[test]
fn a_pin_of_a_device_key_moves_to_the_identity_that_certified_it() {
    let (store, bob) = bob_pinning(phone_key().public_key());
    let verdict = checked(
        Some(&bob),
        BOB,
        ALICE,
        Some(&phone_signs(None)),
        &initiator_body(),
    );
    assert_eq!(verdict, as_phone());
    assert_eq!(store.pinned_key(BOB, ALICE), Some(identity().public_key()));
    let saved = store.saved.lock().unwrap().clone();
    assert_eq!(saved.len(), 1);
    assert_eq!(saved[0].replaces, Some(phone_key().public_key()));
    assert!(store.changes().is_empty());
}

/// Only the pinned key itself can move the pin: a certificate for another device does not.
#[test]
fn a_pin_of_one_device_key_does_not_move_for_another_device() {
    let other_device = AccountSigningKey::from_seed([3; 32]);
    let (store, bob) = bob_pinning(other_device.public_key());
    let verdict = checked(
        Some(&bob),
        BOB,
        ALICE,
        Some(&phone_signs(None)),
        &initiator_body(),
    );
    refused_with(verdict, ErrorCode::P2pKexPeerKeyChanged);
    assert_eq!(
        store.pinned_key(BOB, ALICE),
        Some(other_device.public_key())
    );
}
