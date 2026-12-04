//! A pairing end to end in memory, with real ML-KEM-1024 and ML-DSA-65, and each attack the
//! design names: a forged certificate, a replayed offer, a third party answering the offer, a
//! grant from another pairing, and a QR code for another offer.

use super::*;
use crate::account_signing_key::AccountSigningKey;
use crate::device_cert::{DeviceCertificate, RevocationList};

const NOW: u64 = 1_800_000_000;
const WAKE: [u8; 32] = [8; 32];

fn identity() -> AccountSigningKey {
    AccountSigningKey::from_seed([1; 32])
}

fn joining(nonce: u8) -> JoiningDevice {
    let key = AccountSigningKey::from_seed([2; 32]);
    JoiningDevice::from_parts(key, [4; 16], &[nonce; 64], [nonce; 32], Some(WAKE), NOW).unwrap()
}

fn approve(
    joining: &JoiningDevice,
    used: &mut UsedOffers,
) -> Result<ApproverPairing, PairingError> {
    let code = PairingCode::from_bytes(&joining.code().to_bytes())?;
    ApproverPairing::begin(
        &code,
        joining.offer().clone(),
        identity().public_key(),
        used,
        NOW + 5,
    )
}

#[test]
fn a_confirmed_pairing_certifies_the_new_device_under_the_identity() {
    let new = joining(3);
    let approver = approve(&new, &mut UsedOffers::none()).unwrap();
    let heard = new.receive_hello(approver.hello()).unwrap();
    assert_eq!(heard.short_code(), approver.short_code());
    assert_eq!(heard.short_code().len(), 6);
    let grant = approver
        .confirm()
        .seal(&identity(), 0, None, b"account".to_vec(), NOW + 9)
        .unwrap();
    let joined = heard.confirm().open(&grant).unwrap();
    assert_eq!(joined.identity_key, identity().public_key());
    assert_eq!(joined.certificate.verify(&identity().public_key()), Ok(()));
    assert_eq!(
        joined.certificate.device_key,
        joined.device_key.public_key()
    );
    assert_eq!(joined.account, b"account");
    assert_eq!(joined.certificate.wake_key_digest, Some(WAKE));
}

/// Control: drop `used.claim` from `ApproverPairing::begin` → the second begin succeeds.
#[test]
fn an_offer_is_paired_once() {
    let new = joining(3);
    let mut used = UsedOffers::none();
    assert!(approve(&new, &mut used).is_ok());
    assert!(matches!(
        approve(&new, &mut used),
        Err(PairingError::Replayed)
    ));
    assert!(
        approve(&joining(5), &mut used).is_ok(),
        "another offer is fresh"
    );
}

#[test]
fn a_qr_code_for_another_offer_is_refused() {
    let (shown, fetched) = (joining(3), joining(5));
    let code = shown.code();
    let refused = ApproverPairing::begin(
        &code,
        fetched.offer().clone(),
        identity().public_key(),
        &mut UsedOffers::none(),
        NOW,
    );
    assert!(matches!(refused, Err(PairingError::OfferMismatch)));
    assert_eq!(
        PairingCode::from_bytes(&[9; 33]),
        Err(PairingError::MalformedCode)
    );
}

#[test]
fn an_expired_offer_is_refused() {
    let new = joining(3);
    let refused = ApproverPairing::begin(
        &new.code(),
        new.offer().clone(),
        identity().public_key(),
        &mut UsedOffers::none(),
        NOW + OFFER_LIFETIME_S + 1,
    );
    assert!(matches!(refused, Err(PairingError::OfferExpired)));
}

/// A third party who read the offer from the mailbox answers it first: the new device shows a
/// code the real approver does not, so the person refuses. Control: derive the short code from
/// the offer digest alone in `derive` → the codes match and this fails.
#[test]
fn a_hello_from_someone_else_shows_a_different_code() {
    let new = joining(3);
    let real = approve(&new, &mut UsedOffers::none()).unwrap();
    let (ciphertext, _) =
        citadel_pqcrypto::kem_encapsulate(PAIRING_KEM, &new.offer().kem_key).unwrap();
    let rogue = PairingHello {
        identity_key: AccountSigningKey::from_seed([9; 32]).public_key(),
        kem_ciphertext: ciphertext,
    };
    let heard = new.receive_hello(&rogue).unwrap();
    assert_ne!(heard.short_code(), real.short_code());
}

/// Answers the offer as the approver would, then seals a certificate `issuer` made for the offered
/// device and the wake key `wake`, and returns what the new device makes of it.
fn open_certified_by(
    issuer: &AccountSigningKey,
    wake: Option<[u8; 32]>,
) -> Result<JoinedDevice, PairingError> {
    let new = joining(3);
    let (kem_ciphertext, shared) =
        citadel_pqcrypto::kem_encapsulate(PAIRING_KEM, &new.offer().kem_key).unwrap();
    let hello = PairingHello {
        identity_key: identity().public_key(),
        kem_ciphertext,
    };
    let digest = new.offer().digest();
    let keys = derive(&shared, &digest, &hello);
    let offer = new.offer().clone();
    let certificate =
        DeviceCertificate::issue(issuer, offer.device_id, offer.device_key, NOW, 0, wake).unwrap();
    let contents = GrantContents {
        certificate,
        revocations: None,
        account: vec![],
    };
    let grant = seal_contents(&keys, &digest, &contents).unwrap();
    new.receive_hello(&hello).unwrap().confirm().open(&grant)
}

/// The forger answered the offer itself, so it holds the grant key, and seals a certificate its
/// own identity made while the hello named the victim's identity.
#[test]
fn a_forged_certificate_is_refused_by_the_new_device() {
    let forger = AccountSigningKey::from_seed([9; 32]);
    let opened = open_certified_by(&forger, Some(WAKE));
    assert!(matches!(opened, Err(PairingError::GrantInvalid(_))));
}

/// Control: drop the wake digest comparison from `ConfirmedJoin::open` → this grant opens.
#[test]
fn a_grant_vouching_for_another_wake_key_is_refused() {
    assert!(open_certified_by(&identity(), Some(WAKE)).is_ok());
    let opened = open_certified_by(&identity(), Some([1; 32]));
    assert!(matches!(opened, Err(PairingError::GrantInvalid(_))));
}

#[test]
fn a_grant_sealed_for_another_pairing_does_not_open() {
    let (first, second) = (joining(3), joining(5));
    let mut used = UsedOffers::none();
    let first_approval = approve(&first, &mut used).unwrap();
    let grant = first_approval
        .confirm()
        .seal(&identity(), 0, None, vec![], NOW)
        .unwrap();
    let second_approval = approve(&second, &mut used).unwrap();
    let heard = second.receive_hello(second_approval.hello()).unwrap();
    assert!(matches!(
        heard.confirm().open(&grant),
        Err(PairingError::GrantUnreadable)
    ));
}

#[test]
fn a_grant_whose_own_list_revokes_the_device_is_refused() {
    let new = joining(3);
    let approver = approve(&new, &mut UsedOffers::none()).unwrap();
    let heard = new.receive_hello(approver.hello()).unwrap();
    let list = RevocationList::issue(&identity(), 1, vec![[4; 16]]).unwrap();
    let grant = approver
        .confirm()
        .seal(&identity(), 1, Some(list), vec![], NOW)
        .unwrap();
    assert!(matches!(
        heard.confirm().open(&grant),
        Err(PairingError::GrantInvalid(_))
    ));
}

#[test]
fn only_the_identity_the_hello_named_may_seal() {
    let new = joining(3);
    let approver = approve(&new, &mut UsedOffers::none()).unwrap();
    let other = AccountSigningKey::from_seed([9; 32]);
    let sealed = approver.confirm().seal(&other, 0, None, vec![], NOW);
    assert!(matches!(sealed, Err(PairingError::GrantInvalid(_))));
}

#[test]
fn the_qr_payload_is_small() {
    assert_eq!(joining(3).code().to_bytes().len(), 33);
}

/// The QR code commits to the wake key too, so a relay that swaps the offer's wake digest is
/// refused as an offer mismatch. Control: drop the wake digest from `PairingOffer::digest` → the
/// swapped offer is accepted.
#[test]
fn an_offer_whose_wake_key_was_swapped_is_refused() {
    let new = joining(3);
    let code = PairingCode::from_bytes(&new.code().to_bytes()).unwrap();
    let mut swapped = new.offer().clone();
    swapped.wake_key_digest = Some([1; 32]);
    let begun = ApproverPairing::begin(
        &code,
        swapped,
        identity().public_key(),
        &mut UsedOffers::none(),
        NOW + 5,
    );
    assert!(matches!(begun, Err(PairingError::OfferMismatch)));
}
