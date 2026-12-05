//! A wake key is accepted only when the device's certificate vouches for exactly it, under the
//! account's identity, for the device registering, and the published list does not revoke it.

use super::*;
use crate::account_signing_key::AccountSigningKey;

const PHONE: DeviceId = [7; 16];
const WAKE: &[u8] = b"the phone's ML-KEM-768 wake key";

fn identity() -> AccountSigningKey {
    AccountSigningKey::from_seed([1; 32])
}

fn cert_by(issuer: &AccountSigningKey, wake: Option<[u8; 32]>) -> DeviceCertificate {
    let device = AccountSigningKey::from_seed([2; 32]).public_key();
    DeviceCertificate::issue(issuer, PHONE, device, 1, 0, wake).unwrap()
}

fn check(cert: &DeviceCertificate, list: Option<&RevocationList>) -> Result<(), WakeKeyRefusal> {
    verify_wake_key(cert, &identity().public_key(), list, &PHONE, WAKE)
}

#[test]
fn a_certified_wake_key_is_accepted() {
    assert_eq!(
        check(&cert_by(&identity(), Some(wake_key_digest(WAKE))), None),
        Ok(())
    );
    let unrelated = RevocationList::issue(&identity(), 2, vec![[9; 16]]).unwrap();
    let cert = cert_by(&identity(), Some(wake_key_digest(WAKE)));
    assert_eq!(check(&cert, Some(&unrelated)), Ok(()));
}

#[test]
fn a_certificate_from_another_identity_is_refused() {
    let stranger = AccountSigningKey::from_seed([9; 32]);
    let cert = cert_by(&stranger, Some(wake_key_digest(WAKE)));
    assert!(matches!(
        check(&cert, None),
        Err(WakeKeyRefusal::BadCertificate(_))
    ));
}

#[test]
fn a_certificate_for_another_device_is_refused() {
    let cert = cert_by(&identity(), Some(wake_key_digest(WAKE)));
    let other: DeviceId = [8; 16];
    assert_eq!(
        verify_wake_key(&cert, &identity().public_key(), None, &other, WAKE),
        Err(WakeKeyRefusal::OtherDevice)
    );
}

#[test]
fn a_certificate_vouching_for_no_wake_key_is_refused() {
    assert_eq!(
        check(&cert_by(&identity(), None), None),
        Err(WakeKeyRefusal::NoWakeKey)
    );
}

#[test]
fn an_uncertified_wake_key_is_refused() {
    let cert = cert_by(&identity(), Some(wake_key_digest(b"another wake key")));
    assert_eq!(check(&cert, None), Err(WakeKeyRefusal::OtherWakeKey));
}

#[test]
fn a_revoked_device_is_refused() {
    let cert = cert_by(&identity(), Some(wake_key_digest(WAKE)));
    let list = RevocationList::issue(&identity(), 2, vec![PHONE]).unwrap();
    assert_eq!(check(&cert, Some(&list)), Err(WakeKeyRefusal::Revoked));
}

#[test]
fn a_list_from_another_identity_is_refused() {
    let cert = cert_by(&identity(), Some(wake_key_digest(WAKE)));
    let forged = RevocationList::issue(&AccountSigningKey::from_seed([9; 32]), 2, vec![]).unwrap();
    assert!(matches!(
        check(&cert, Some(&forged)),
        Err(WakeKeyRefusal::BadCertificate(_))
    ));
}
