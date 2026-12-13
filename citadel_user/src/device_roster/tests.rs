//! The roster's rules, each with the control that breaks it.

use super::grant::{device_key_digest, ENROLMENT_LIFETIME_MS};
use super::*;
use crate::account_signing_key::AccountSigningKey;
use crate::auth::pq::kem::{FactorKeypair, FactorSeed, SEED_LEN};
use crate::device_cert::{RevocationList, FIRST_DEVICE};
use citadel_crypt::endpoint_crypto_container::EndpointRatchetConstructor;
use citadel_crypt::ratchets::stacked::StackedRatchet;
use citadel_io::tokio;
use citadel_pqcrypto::constructor_opts::ConstructorOpts;
use citadel_types::crypto::{EncryptionAlgorithm, KemAlgorithm, SecurityLevel};

pub(crate) type Roster = DeviceRoster<StackedRatchet>;
const NOW: u64 = 1_000_000;

pub(crate) fn ratchet() -> StackedRatchet {
    type C = <StackedRatchet as Ratchet>::Constructor;
    let params = EncryptionAlgorithm::AES_GCM_256 + KemAlgorithm::MlKem768Fips203;
    let opts = || ConstructorOpts::new_vec_init(params, SecurityLevel::Standard);
    let psks: &[&[u8]] = &[b"psk"];
    let mut alice = C::new_alice(opts(), 7, 0).unwrap();
    let mut bob = C::new_bob(7, opts(), alice.stage0_alice().unwrap(), psks).unwrap();
    alice.stage1_alice(bob.stage0_bob().unwrap(), psks).unwrap();
    alice.finish().unwrap()
}

pub(super) fn ek(seed: u8) -> EncapsulationKey {
    let keypair = FactorKeypair::derive(&FactorSeed::new([seed; SEED_LEN])).unwrap();
    keypair.encapsulation_key().clone()
}

fn device_key(n: u8) -> Vec<u8> {
    AccountSigningKey::from_seed([n; 32]).public_key()
}

pub(super) fn request(n: u8) -> EnrolmentRequest {
    EnrolmentRequest {
        device_id: [n; 16],
        device_key_digest: device_key_digest(&device_key(n)),
        label: format!("device {n}"),
    }
}

pub(super) fn claim(n: u8, grant: &DeviceEnrolmentGrant) -> EnrolmentClaim {
    EnrolmentClaim {
        grant_id: grant.grant_id,
        secret: grant.secret,
        device_id: [n; 16],
        device_key_digest: device_key_digest(&device_key(n)),
    }
}

pub(super) fn issued(roster: &mut Roster, n: u8) -> DeviceEnrolmentGrant {
    let issuer = (FIRST_DEVICE, "first".to_string());
    roster.issue(ratchet(), issuer, request(n), NOW).unwrap()
}

fn refused(result: Result<EnrolledDevice, AccountError>) {
    assert_eq!(result.unwrap_err().code, ErrorCode::DeviceEnrolmentRefused);
}

/// Control: skip the device #1 push in `issue` → only one candidate, and this fails.
#[test]
fn a_second_device_enrols_and_the_first_stays() {
    let mut roster = Roster::default();
    assert!(roster.syn_candidates().is_none());
    let grant = issued(&mut roster, 2);
    let _ = roster
        .enrol(&claim(2, &grant), ek(2), ratchet(), NOW + 1)
        .unwrap();
    let ids: Vec<_> = roster
        .syn_candidates()
        .unwrap()
        .into_iter()
        .map(|c| c.0)
        .collect();
    assert_eq!(ids, vec![FIRST_DEVICE, [2; 16]]);
    assert!(roster.device(&FIRST_DEVICE).unwrap().sign_in_ek.is_none());
    assert_eq!(roster.device(&[2; 16]).unwrap().sign_in_ek, Some(ek(2)));
    assert_eq!(roster.list().len(), 2);
}

/// Control: keep the pending grant in `enrol` (index instead of `swap_remove`) → the second
/// use enrols.
#[test]
fn a_grant_works_once() {
    let mut roster = Roster::default();
    let grant = issued(&mut roster, 2);
    let _ = roster
        .enrol(&claim(2, &grant), ek(2), ratchet(), NOW)
        .unwrap();
    refused(roster.enrol(&claim(2, &grant), ek(2), ratchet(), NOW));
}

/// Control: drop `self.live(now_ms)` from `admits` → the late claim enrols.
#[test]
fn an_expired_grant_is_refused() {
    let mut roster = Roster::default();
    let grant = issued(&mut roster, 2);
    let late = NOW + ENROLMENT_LIFETIME_MS;
    refused(roster.enrol(&claim(2, &grant), ek(2), ratchet(), late));
}

/// Controls: drop the key, device or secret comparison from `admits` → its claim enrols. A
/// refused claim spends the grant, so the genuine one after it is refused too.
#[test]
fn a_wrong_key_device_or_secret_is_refused_and_spends_the_grant() {
    let cases: [fn(&mut EnrolmentClaim); 3] = [
        |c| c.device_key_digest = device_key_digest(&device_key(9)),
        |c| c.device_id = [9; 16],
        |c| c.secret[0] ^= 1,
    ];
    for tamper in cases {
        let mut roster = Roster::default();
        let grant = issued(&mut roster, 2);
        let mut forged = claim(2, &grant);
        tamper(&mut forged);
        refused(roster.enrol(&forged, ek(2), ratchet(), NOW));
        refused(roster.enrol(&claim(2, &grant), ek(2), ratchet(), NOW));
    }
}

/// Control: raise `MAX_DEVICES` past the loop → the last issue succeeds.
#[test]
fn the_roster_is_bounded() {
    let mut roster = Roster::default();
    for n in 2..=MAX_DEVICES as u8 {
        let _ = issued(&mut roster, n);
    }
    let issuer = (FIRST_DEVICE, String::new());
    let full = roster.issue(ratchet(), issuer, request(200), NOW);
    assert_eq!(full.unwrap_err().code, ErrorCode::DeviceRosterFull);
}

fn list(epoch: u64, revoked: Vec<DeviceId>) -> RevocationList {
    RevocationList::issue(&AccountSigningKey::from_seed([1; 32]), epoch, revoked).unwrap()
}

fn identity() -> Vec<u8> {
    device_key(1)
}

/// Controls: drop the epoch check → the older list replaces the newer; drop the identity check
/// → a stranger's list is kept; drop `retain` on devices → the revoked device stays a candidate.
#[test]
fn revocations_pin_the_identity_keep_the_newest_and_remove_devices() {
    let mut roster = Roster::default();
    let grant = issued(&mut roster, 2);
    let _ = roster
        .enrol(&claim(2, &grant), ek(2), ratchet(), NOW)
        .unwrap();
    let removed = roster.publish(identity(), list(2, vec![[2; 16]])).unwrap();
    assert_eq!(removed, vec![[2; 16]]);
    assert!(roster.device(&[2; 16]).is_none());
    let again = roster.publish(identity(), list(2, vec![[2; 16]])).unwrap();
    assert!(again.is_empty());

    let older = roster.publish(identity(), list(1, vec![]));
    assert_eq!(older.unwrap_err().code, ErrorCode::DeviceRevocationsRefused);
    let stranger = AccountSigningKey::from_seed([8; 32]);
    let foreign = RevocationList::issue(&stranger, 9, vec![]).unwrap();
    let pinned = roster.publish(stranger.public_key(), foreign);
    assert_eq!(
        pinned.unwrap_err().code,
        ErrorCode::DeviceRevocationsRefused
    );
    let mut forged = list(5, vec![]);
    forged.revoked.push([7; 16]);
    let forged = roster.publish(identity(), forged);
    assert_eq!(
        forged.unwrap_err().code,
        ErrorCode::DeviceRevocationsRefused
    );
    assert_eq!(roster.revocations().unwrap().list.epoch, 2);
}

/// Control: drop `is_revoked` from `issue`'s `known` → a revoked device is granted again.
#[test]
fn a_revoked_device_is_not_granted_again() {
    let mut roster = Roster::default();
    let _ = roster.publish(identity(), list(1, vec![[2; 16]])).unwrap();
    let issuer = (FIRST_DEVICE, String::new());
    let again = roster.issue(ratchet(), issuer, request(2), NOW);
    assert_eq!(again.unwrap_err().code, ErrorCode::DeviceEnrolmentRefused);
}

/// Control: leave `devices` as it is in `clear_devices` → candidates remain.
#[test]
fn recovery_clears_every_device() {
    let mut roster = Roster::default();
    let grant = issued(&mut roster, 2);
    let _ = roster
        .enrol(&claim(2, &grant), ek(2), ratchet(), NOW)
        .unwrap();
    roster.clear_devices();
    assert!(roster.syn_candidates().is_none());
    assert!(roster.list().is_empty());
}

/// Control: return `Ok(())` for every policy in `admits_device_sign_in` → the password-and-key
/// account admits a device.
#[citadel_io::tokio::test]
async fn a_policy_that_needs_two_factors_refuses_devices() {
    let mut record = crate::auth::pq::tests::register("pw").await;
    assert!(admits_device_sign_in(Some(&record)).is_ok());
    record.policy = SignInPolicy::PasswordAndKey;
    let refused = admits_device_sign_in(Some(&record)).unwrap_err();
    assert_eq!(refused.code, ErrorCode::DeviceSignInNeedsMoreFactors);
    assert!(admits_device_sign_in(None).is_err());
}

/// Controls: leave the channel binding or the sign-in key out of `EnrolStart::signed_body` →
/// a signature made for one exchange or key verifies for another.
#[test]
fn an_enrolment_signature_binds_the_exchange_and_both_keys() {
    use crate::auth::pq::messages::EnrolStart;
    use crate::device_cert::verify_device_signature;
    let key = AccountSigningKey::from_seed([2; 32]);
    let public = key.public_key();
    let body = |binding: [u8; 32], ek_seed: u8| {
        EnrolStart::signed_body(7, &binding, &[1; 16], &[2; 16], &public, &ek(ek_seed))
    };
    let signature = key.sign(&body([5; 32], 2));
    assert!(verify_device_signature(&public, body([5; 32], 2), &signature).is_ok());
    assert!(verify_device_signature(&public, body([6; 32], 2), &signature).is_err());
    assert!(verify_device_signature(&public, body([5; 32], 3), &signature).is_err());
    let stranger = AccountSigningKey::from_seed([9; 32]).public_key();
    assert!(verify_device_signature(&stranger, body([5; 32], 2), &signature).is_err());
}

/// Control: write the seed before the id in `DeviceSignIn::to_bytes` → the round trip changes
/// the key.
#[test]
fn a_device_sign_in_key_survives_storage() {
    let device = DeviceSignIn::generate([4; 16]);
    let kept = DeviceSignIn::from_bytes(&device.to_bytes()).unwrap();
    assert_eq!(kept.device_id, [4; 16]);
    assert_eq!(
        kept.encapsulation_key().unwrap(),
        device.encapsulation_key().unwrap()
    );
    assert!(DeviceSignIn::from_bytes(&device.to_bytes()[..20]).is_err());
}
