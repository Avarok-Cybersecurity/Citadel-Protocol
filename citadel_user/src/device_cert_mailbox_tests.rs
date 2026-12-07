//! A mailbox key is accepted only when the device's certified key signed it, under the account's
//! identity, for the device publishing, and the published list does not revoke it.

use super::*;

const PHONE: DeviceId = [7; 16];
const KEY: &[u8] = b"the phone's mailbox key";

fn identity() -> AccountSigningKey {
    AccountSigningKey::from_seed([1; 32])
}

fn phone_key() -> AccountSigningKey {
    AccountSigningKey::from_seed([2; 32])
}

fn cert_by(issuer: &AccountSigningKey, device: DeviceId) -> DeviceCertificate {
    DeviceCertificate::issue(issuer, device, phone_key().public_key(), 1, 0, None).unwrap()
}

fn published(signer: &AccountSigningKey, cert: DeviceCertificate) -> PublishedMailboxKey {
    PublishedMailboxKey::sign(signer, &identity().public_key(), cert, KEY.to_vec())
}

fn check(
    key: &PublishedMailboxKey,
    list: Option<&RevocationList>,
) -> Result<(), MailboxKeyRefusal> {
    key.verify(&identity().public_key(), list, &PHONE)
}

#[test]
fn a_key_the_certified_device_signed_is_accepted_and_survives_the_encoding() {
    let key = published(&phone_key(), cert_by(&identity(), PHONE));
    let unrelated = RevocationList::issue(&identity(), 2, vec![[9; 16]]).unwrap();
    assert_eq!(check(&key, Some(&unrelated)), Ok(()));
    let decoded = PublishedMailboxKey::from_bytes(&key.to_bytes().unwrap()).unwrap();
    assert_eq!((check(&decoded, None), decoded), (Ok(()), key));
}

/// The first device's certificate certifies the identity key itself, so the root signs as itself.
#[test]
fn the_root_signs_its_own_key_with_the_identity_key() {
    let cert = DeviceCertificate::issue(&identity(), [0; 16], identity().public_key(), 1, 0, None);
    let key = PublishedMailboxKey::sign(
        &identity(),
        &identity().public_key(),
        cert.unwrap(),
        KEY.to_vec(),
    );
    assert_eq!(key.verify(&identity().public_key(), None, &[0; 16]), Ok(()));
}

#[test]
fn a_key_signed_by_another_key_than_the_certified_one_is_refused() {
    let key = published(
        &AccountSigningKey::from_seed([3; 32]),
        cert_by(&identity(), PHONE),
    );
    assert!(matches!(
        check(&key, None),
        Err(MailboxKeyRefusal::BadSignature(_))
    ));
}

#[test]
fn a_substituted_key_is_refused() {
    let mut key = published(&phone_key(), cert_by(&identity(), PHONE));
    key.mailbox_key = b"a key the server chose".to_vec();
    assert!(matches!(
        check(&key, None),
        Err(MailboxKeyRefusal::BadSignature(_))
    ));
}

#[test]
fn a_certificate_from_another_identity_is_refused() {
    let key = published(
        &phone_key(),
        cert_by(&AccountSigningKey::from_seed([9; 32]), PHONE),
    );
    assert!(matches!(
        check(&key, None),
        Err(MailboxKeyRefusal::BadCertificate(_))
    ));
}

#[test]
fn another_devices_certificate_is_refused() {
    let key = published(&phone_key(), cert_by(&identity(), [8; 16]));
    assert_eq!(check(&key, None), Err(MailboxKeyRefusal::OtherDevice));
}

#[test]
fn a_revoked_device_is_refused_and_a_forged_list_is_not_trusted() {
    let key = published(&phone_key(), cert_by(&identity(), PHONE));
    let list = RevocationList::issue(&identity(), 1, vec![PHONE]).unwrap();
    assert_eq!(check(&key, Some(&list)), Err(MailboxKeyRefusal::Revoked));
    let forged = RevocationList::issue(&AccountSigningKey::from_seed([9; 32]), 1, vec![]).unwrap();
    assert!(matches!(
        check(&key, Some(&forged)),
        Err(MailboxKeyRefusal::BadCertificate(_))
    ));
}

#[test]
fn bytes_that_are_not_a_published_key_are_malformed() {
    assert_eq!(
        PublishedMailboxKey::from_bytes(b"\xff\xff\xff\xff\xff\xff\xff\xff"),
        Err(MailboxKeyRefusal::Malformed)
    );
}
