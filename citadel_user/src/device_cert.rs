//! One identity across an account's devices: the account's identity key certifies each device's
//! key, and revokes devices with a signed list.
//!
//! The identity key is the account's root, an ML-DSA-65 key ([`AccountSigningKey`]). Peers pin it.
//! Each other device holds its own ML-DSA-65 key and a [`DeviceCertificate`] the identity key made
//! for it; that device signs its P2P key exchanges with its own key and presents the certificate
//! (`citadel_proto::proto::peer::kex_auth`). The device that holds the identity key signs with it
//! directly and needs no certificate, which is how an account from before certificates migrates:
//! its key becomes the root unchanged, and every pin of it stays valid.
//!
//! ```text
//! cert_body = "citadel-device-cert-v1" ‖ 0x00 ‖ identity_key ‖ device_id ‖ device_key
//!           ‖ u64be(issued_at_s) ‖ u64be(epoch) ‖ (0x00 | 0x01 ‖ wake_key_digest)
//! list_body = "citadel-device-revocations-v1" ‖ 0x00 ‖ identity_key ‖ u64be(epoch)
//!           ‖ u32be(n) ‖ device_id × n
//! ```
//!
//! Both are signed by the identity key (ML-DSA-65, pure, empty context) and name it in the signed
//! bytes, so neither can be presented under another identity. A revocation list is the whole set
//! of revoked devices at its epoch; a peer keeps the one with the highest epoch it has verified,
//! so a list with a lower epoch (one a relay replays) never undoes a revocation. A certificate's
//! epoch is the account's list epoch when the certificate was issued. A certificate may also vouch
//! for the device's push wake key, by its SHA3-256 digest (`device_cert_wake`).

use crate::account_signing_key::AccountSigningKey;
use citadel_types::crypto::SigAlgorithm;
use serde::{Deserialize, Serialize};

/// The domain every device certificate is signed under.
pub const DEVICE_CERT_DOMAIN: &[u8] = b"citadel-device-cert-v1";
/// The domain every revocation list is signed under.
pub const DEVICE_REVOCATIONS_DOMAIN: &[u8] = b"citadel-device-revocations-v1";
/// Encoded ML-DSA-65 verifying-key length.
pub const DEVICE_KEY_LEN: usize = 1952;
/// The most devices one revocation list may name: bounds what a peer stores and verifies.
pub const MAX_REVOKED_DEVICES: usize = 1024;

/// A device's random, permanent name within its account.
pub type DeviceId = [u8; 16];

/// The account's first device: the one its never-enrolled bundle belongs to, and that bundle's
/// name once the first enrolment turns it into device #1 (`DeviceRoster::issue`). A login that
/// presents no device signs in as it. Every other device's id is random, and an enrolment naming
/// this one is refused.
pub const FIRST_DEVICE: DeviceId = [0; 16];

/// The device a login signs in as: the one it presented, or [`FIRST_DEVICE`] when it presented
/// none (the account's one bundle, or device #1's).
pub fn signed_in_as(presented: Option<DeviceId>) -> DeviceId {
    presented.unwrap_or(FIRST_DEVICE)
}

/// Why a certificate or a revocation list was not accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceCertError {
    /// The certified key is not an encoded ML-DSA-65 verifying key.
    MalformedDeviceKey,
    /// The list names more than [`MAX_REVOKED_DEVICES`] devices.
    TooManyRevoked(usize),
    /// The signature does not verify under the identity key.
    BadSignature(String),
}

impl std::fmt::Display for DeviceCertError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MalformedDeviceKey => f.write_str("the certified device key is malformed"),
            Self::TooManyRevoked(n) => write!(f, "a revocation list naming {n} devices"),
            Self::BadSignature(why) => write!(f, "not signed by the identity key: {why}"),
        }
    }
}

/// The identity key's statement that `device_key` is one of the account's devices.
#[derive(Clone, Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct DeviceCertificate {
    pub device_id: DeviceId,
    /// The device's encoded ML-DSA-65 verifying key.
    pub device_key: Vec<u8>,
    /// Seconds since the Unix epoch, on the issuing device's clock.
    pub issued_at_s: u64,
    /// The account's revocation-list epoch when this was issued.
    pub epoch: u64,
    /// SHA3-256 of the device's ML-KEM-768 push wake key, when the identity vouches for one.
    pub wake_key_digest: Option<[u8; 32]>,
    /// The identity key's signature over the certificate body (module docs).
    pub signature: Vec<u8>,
}

/// The identity key's whole set of revoked devices, at `epoch`.
#[derive(Clone, Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct RevocationList {
    pub epoch: u64,
    pub revoked: Vec<DeviceId>,
    /// The identity key's signature over the list body (module docs).
    pub signature: Vec<u8>,
}

fn domained(domain: &[u8], identity_key: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(domain.len() + 1 + identity_key.len() + 64);
    body.extend_from_slice(domain);
    body.push(0);
    body.extend_from_slice(identity_key);
    body
}

/// Whether `device_key` signed `body`: what an enrolling device proves it holds its key with.
pub fn verify_device_signature(
    device_key: &[u8],
    body: Vec<u8>,
    signature: &[u8],
) -> Result<(), DeviceCertError> {
    verify_under(device_key, body, signature)
}

fn verify_under(
    identity_key: &[u8],
    body: Vec<u8>,
    signature: &[u8],
) -> Result<(), DeviceCertError> {
    citadel_pqcrypto::signature_verify(body, signature, identity_key, SigAlgorithm::MlDsa65)
        .map_err(|err| DeviceCertError::BadSignature(err.into_string()))
}

impl DeviceCertificate {
    /// The bytes the identity key signs (module docs).
    pub fn body(
        identity_key: &[u8],
        device_id: &DeviceId,
        device_key: &[u8],
        issued_at_s: u64,
        epoch: u64,
        wake_key_digest: Option<&[u8; 32]>,
    ) -> Vec<u8> {
        let mut body = domained(DEVICE_CERT_DOMAIN, identity_key);
        body.extend_from_slice(device_id);
        body.extend_from_slice(device_key);
        body.extend_from_slice(&issued_at_s.to_be_bytes());
        body.extend_from_slice(&epoch.to_be_bytes());
        match wake_key_digest {
            None => body.push(0),
            Some(digest) => {
                body.push(1);
                body.extend_from_slice(digest);
            }
        }
        body
    }

    /// `identity`'s certificate for `device_key`, vouching for the wake key `wake_key_digest`
    /// names when there is one.
    pub fn issue(
        identity: &AccountSigningKey,
        device_id: DeviceId,
        device_key: Vec<u8>,
        issued_at_s: u64,
        epoch: u64,
        wake_key_digest: Option<[u8; 32]>,
    ) -> Result<Self, DeviceCertError> {
        if device_key.len() != DEVICE_KEY_LEN {
            return Err(DeviceCertError::MalformedDeviceKey);
        }
        let identity_key = identity.public_key();
        let body = Self::body(
            &identity_key,
            &device_id,
            &device_key,
            issued_at_s,
            epoch,
            wake_key_digest.as_ref(),
        );
        Ok(Self {
            signature: identity.sign(&body),
            device_id,
            device_key,
            issued_at_s,
            epoch,
            wake_key_digest,
        })
    }

    /// Whether `identity_key` made this certificate.
    pub fn verify(&self, identity_key: &[u8]) -> Result<(), DeviceCertError> {
        if self.device_key.len() != DEVICE_KEY_LEN {
            return Err(DeviceCertError::MalformedDeviceKey);
        }
        let body = Self::body(
            identity_key,
            &self.device_id,
            &self.device_key,
            self.issued_at_s,
            self.epoch,
            self.wake_key_digest.as_ref(),
        );
        verify_under(identity_key, body, &self.signature)
    }
}

impl RevocationList {
    /// The bytes the identity key signs (module docs).
    pub fn body(identity_key: &[u8], epoch: u64, revoked: &[DeviceId]) -> Vec<u8> {
        let mut body = domained(DEVICE_REVOCATIONS_DOMAIN, identity_key);
        body.extend_from_slice(&epoch.to_be_bytes());
        body.extend_from_slice(&(revoked.len() as u32).to_be_bytes());
        revoked.iter().for_each(|id| body.extend_from_slice(id));
        body
    }

    /// `identity`'s list revoking `revoked` at `epoch`.
    pub fn issue(
        identity: &AccountSigningKey,
        epoch: u64,
        revoked: Vec<DeviceId>,
    ) -> Result<Self, DeviceCertError> {
        if revoked.len() > MAX_REVOKED_DEVICES {
            return Err(DeviceCertError::TooManyRevoked(revoked.len()));
        }
        let body = Self::body(&identity.public_key(), epoch, &revoked);
        Ok(Self {
            signature: identity.sign(&body),
            epoch,
            revoked,
        })
    }

    /// Whether `identity_key` made this list.
    pub fn verify(&self, identity_key: &[u8]) -> Result<(), DeviceCertError> {
        if self.revoked.len() > MAX_REVOKED_DEVICES {
            return Err(DeviceCertError::TooManyRevoked(self.revoked.len()));
        }
        let body = Self::body(identity_key, self.epoch, &self.revoked);
        verify_under(identity_key, body, &self.signature)
    }

    /// Whether this list revokes `device_id`.
    pub fn revokes(&self, device_id: &DeviceId) -> bool {
        self.revoked.contains(device_id)
    }
}

/// The list a peer keeps: `presented` when it is newer than `known`, otherwise `known`. Both must
/// already be verified under the same identity key.
pub fn fresher<'a>(
    known: Option<&'a RevocationList>,
    presented: Option<&'a RevocationList>,
) -> Option<&'a RevocationList> {
    match (known, presented) {
        (Some(known), Some(presented)) if presented.epoch > known.epoch => Some(presented),
        (Some(known), _) => Some(known),
        (None, presented) => presented,
    }
}

#[cfg(test)]
#[path = "device_cert_tests.rs"]
mod tests;
