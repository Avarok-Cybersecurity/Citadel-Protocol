//! Per-device bundles in the localhost suite: a device's keys, a grant for it, and its enrolment.

use citadel_io::ErrorCode;
use citadel_sdk::prelude::*;
use citadel_user::account_signing_key::AccountSigningKey;
use citadel_user::device_cert::{DeviceId, RevocationList, FIRST_DEVICE};
use citadel_user::device_roster::{device_key_digest, DeviceEnrolmentGrant, EnrolmentRequest};
use std::net::SocketAddr;

/// Device `n`: its id and its ML-DSA-65 key, both derived from `n`. Device 1 is the account's
/// first device, so its id is `FIRST_DEVICE`.
pub fn device(n: u8) -> (DeviceId, AccountSigningKey) {
    let id = if n == 1 { FIRST_DEVICE } else { [n; 16] };
    (id, AccountSigningKey::from_seed([n; 32]))
}

/// The account's identity root in these tests.
pub fn identity() -> AccountSigningKey {
    AccountSigningKey::from_seed([200; 32])
}

pub fn revoking(epoch: u64, revoked: Vec<DeviceId>) -> RevocationList {
    RevocationList::issue(&identity(), epoch, revoked).unwrap()
}

/// What device #1 asks a grant for device `n` with.
pub fn request(n: u8) -> EnrolmentRequest {
    let (device_id, key) = device(n);
    EnrolmentRequest {
        device_id,
        device_key_digest: device_key_digest(&key.public_key()),
        label: format!("device {n}"),
    }
}

/// Device #1, the laptop, names itself `FIRST_DEVICE`, as `issue` requires.
pub async fn grant_for(
    conn: &CitadelClientServerConnection<StackedRatchet>,
    n: u8,
) -> Result<DeviceEnrolmentGrant, NetworkError> {
    let issuer = (device(1).0, "laptop".to_string());
    conn.issue_device_enrolment(request(n), issuer).await
}

pub fn enrolment(user: &str, grant: DeviceEnrolmentGrant, n: u8) -> DeviceEnrolment {
    let (device_id, device_key) = device(n);
    DeviceEnrolment {
        username: user.to_string(),
        grant,
        device_id,
        device_key,
    }
}

pub async fn enrol(
    remote: &NodeRemote<StackedRatchet>,
    addr: SocketAddr,
    enrolment: DeviceEnrolment,
) -> Result<EnrolSuccess, NetworkError> {
    remote
        .enrol_device(
            addr,
            enrolment,
            citadel_sdk::prelude::default_session_security_settings(),
            None,
            CertVerification::SelfSignedAccepted,
        )
        .await
}

pub async fn as_device(
    remote: &NodeRemote<StackedRatchet>,
    user: &str,
    device: DeviceSignIn,
) -> Result<CitadelClientServerConnection<StackedRatchet>, NetworkError> {
    remote
        .connect_with_defaults(
            AuthenticationRequest::sign_in(user.to_string(), SignInFactors::device(device)),
            CertVerification::SelfSignedAccepted,
        )
        .await
}

pub fn refused_as<T: std::fmt::Debug>(
    result: Result<T, NetworkError>,
    code: ErrorCode,
    what: &str,
) {
    match result {
        Err(err) => assert_eq!(err.code, code, "{what}: {err}"),
        Ok(value) => panic!("{what} was accepted: {value:?}"),
    }
}

/// The login that proves a device's sign-in is refused, whatever code a refused login carries.
pub fn refused<T>(result: Result<T, NetworkError>, what: &str) {
    assert!(result.is_err(), "{what} was accepted");
}
