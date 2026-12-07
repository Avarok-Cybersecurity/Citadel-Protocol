//! A resume credential kept between runs (`resume/client/stored.rs`).

use super::resume::{ResumeCredential, STORED_LEN, STORED_VERSION};
use super::tests::register;
use super::tests_resume::{issued, resume, HOUR_MS, HOUR_S, NOW};
use citadel_io::{tokio, ErrorCode};

/// Control: write `issued_at_utc` and `valid_until_utc` in each other's place, and the restored
/// credential neither matches the one stored nor resumes.
#[tokio::test]
async fn a_restored_credential_resumes_exactly_as_the_one_stored() {
    let record = register("pw").await;
    let held = issued(&record, HOUR_S);
    let stored = held.to_stored();
    assert_eq!(stored.len(), STORED_LEN);
    let restored = ResumeCredential::from_stored(&stored).unwrap();

    assert_eq!(restored.cid(), held.cid());
    assert_eq!(restored.valid_until_utc(), held.valid_until_utc());
    assert_eq!(restored.issued_at_utc(), held.issued_at_utc());
    assert_eq!(restored.expires_at_local(), held.expires_at_local());
    assert_eq!(restored.to_stored(), stored);
    let _verified = resume(&record, &restored, NOW + HOUR_MS - 1).await.unwrap();
}

#[tokio::test]
async fn a_damaged_record_is_refused_not_presented() {
    let record = register("pw").await;
    let stored = issued(&record, HOUR_S).to_stored();
    let refused = |bytes: &[u8]| ResumeCredential::from_stored(bytes).unwrap_err().code;

    assert_eq!(
        refused(&stored[..STORED_LEN - 1]),
        ErrorCode::PqSignInMalformed
    );
    let mut longer = stored.to_vec();
    longer.push(0);
    assert_eq!(refused(&longer), ErrorCode::PqSignInMalformed);

    let mut other_version = stored.to_vec();
    other_version[0] = STORED_VERSION.wrapping_add(1);
    assert_eq!(refused(&other_version), ErrorCode::PqSignInMalformed);

    // The seed sits before the trailing clock offset; flip a bit of the half that makes the key.
    let mut other_key = stored.to_vec();
    other_key[STORED_LEN - 8 - super::kem::SEED_LEN] ^= 1;
    assert_eq!(refused(&other_key), ErrorCode::PqSignInMalformed);
}

/// Control: drop the key check in `from_stored`, and a grant spliced onto another device's seed
/// is accepted here and refused only by the server.
#[tokio::test]
async fn a_grant_spliced_onto_another_credentials_key_is_refused() {
    let record = register("pw").await;
    let (a, b) = (
        issued(&record, HOUR_S).to_stored(),
        issued(&record, HOUR_S).to_stored(),
    );
    let seed_at = STORED_LEN - 8 - super::kem::SEED_LEN;
    let mut spliced = a.to_vec();
    spliced[seed_at..STORED_LEN - 8].copy_from_slice(&b[seed_at..STORED_LEN - 8]);
    assert!(ResumeCredential::from_stored(&spliced).is_err());
}
