//! Certificates and revocation lists, with real ML-DSA-65 keys. Every check is paired with the
//! forgery it must refuse.

use super::*;

fn identity() -> AccountSigningKey {
    AccountSigningKey::from_seed([1; 32])
}

fn device() -> AccountSigningKey {
    AccountSigningKey::from_seed([2; 32])
}

fn cert() -> DeviceCertificate {
    DeviceCertificate::issue(
        &identity(),
        [7; 16],
        device().public_key(),
        1_700_000_000,
        3,
        Some([5; 32]),
    )
    .expect("a well-formed device key")
}

#[test]
fn a_certificate_verifies_under_its_identity_only() {
    let cert = cert();
    assert_eq!(cert.verify(&identity().public_key()), Ok(()));
    let stranger = AccountSigningKey::from_seed([9; 32]).public_key();
    assert!(matches!(
        cert.verify(&stranger),
        Err(DeviceCertError::BadSignature(_))
    ));
}

/// Every certified field is signed: changing any one of them breaks the signature.
#[test]
fn a_forged_certificate_field_does_not_verify() {
    let identity_key = identity().public_key();
    let forgeries: [fn(&mut DeviceCertificate); 7] = [
        |c| c.device_id[0] ^= 1,
        |c| c.wake_key_digest = Some([6; 32]),
        |c| c.wake_key_digest = None,
        |c| c.device_key = AccountSigningKey::from_seed([3; 32]).public_key(),
        |c| c.issued_at_s += 1,
        |c| c.epoch += 1,
        |c| c.signature[5] ^= 1,
    ];
    for (n, forge) in forgeries.iter().enumerate() {
        let mut forged = cert();
        forge(&mut forged);
        assert!(
            forged.verify(&identity_key).is_err(),
            "forgery {n} verified"
        );
    }
}

/// A stranger's identity certifying a victim's device key cannot pass for the victim's identity.
#[test]
fn a_certificate_from_another_identity_names_that_identity() {
    let stranger = AccountSigningKey::from_seed([9; 32]);
    let by_stranger =
        DeviceCertificate::issue(&stranger, [7; 16], device().public_key(), 1, 0, None).unwrap();
    assert!(by_stranger.verify(&identity().public_key()).is_err());
    assert!(by_stranger.verify(&stranger.public_key()).is_ok());
}

#[test]
fn a_malformed_device_key_is_neither_issued_nor_accepted() {
    assert_eq!(
        DeviceCertificate::issue(&identity(), [7; 16], vec![0; 10], 1, 0, None),
        Err(DeviceCertError::MalformedDeviceKey)
    );
    let mut cert = cert();
    let _ = cert.device_key.pop();
    assert_eq!(
        cert.verify(&identity().public_key()),
        Err(DeviceCertError::MalformedDeviceKey)
    );
}

#[test]
fn a_revocation_list_verifies_and_names_what_it_revokes() {
    let list = RevocationList::issue(&identity(), 4, vec![[7; 16]]).unwrap();
    assert_eq!(list.verify(&identity().public_key()), Ok(()));
    assert!(list.revokes(&[7; 16]) && !list.revokes(&[8; 16]));
    let mut emptied = list.clone();
    emptied.revoked.clear();
    assert!(emptied.verify(&identity().public_key()).is_err());
    let mut rolled_back = list.clone();
    rolled_back.epoch = 9;
    assert!(rolled_back.verify(&identity().public_key()).is_err());
}

#[test]
fn a_list_too_long_is_neither_issued_nor_accepted() {
    let ids = vec![[0; 16]; MAX_REVOKED_DEVICES + 1];
    assert!(RevocationList::issue(&identity(), 1, ids.clone()).is_err());
    let mut list = RevocationList::issue(&identity(), 1, vec![]).unwrap();
    list.revoked = ids;
    assert!(matches!(
        list.verify(&identity().public_key()),
        Err(DeviceCertError::TooManyRevoked(_))
    ));
}

/// Control: return `presented` unconditionally in `fresher` → the replayed older list wins.
#[test]
fn an_older_list_never_replaces_a_newer_one() {
    let old = RevocationList::issue(&identity(), 1, vec![]).unwrap();
    let new = RevocationList::issue(&identity(), 2, vec![[7; 16]]).unwrap();
    assert_eq!(fresher(Some(&new), Some(&old)), Some(&new));
    assert_eq!(fresher(Some(&old), Some(&new)), Some(&new));
    assert_eq!(fresher(None, Some(&old)), Some(&old));
    assert_eq!(fresher(Some(&old), None), Some(&old));
    assert_eq!(fresher(None, None), None);
}
