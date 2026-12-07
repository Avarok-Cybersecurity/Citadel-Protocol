//! Enrolment grants: issued to a signed-in device for a new one, kept by the server only as a
//! hash, and spent the first time they are presented.

use crate::device_cert::DeviceId;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

/// How long a grant lives: the pairing offer's own lifetime.
pub const ENROLMENT_LIFETIME_MS: u64 = 600_000;

const SECRET_DOMAIN: &[u8] = b"citadel-device-enrolment-secret-v1";

/// What a signed-in device asks a grant for: the new device's id, the SHA3-256 digest of its
/// ML-DSA-65 key (`device_key_digest`), and what to call it.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EnrolmentRequest {
    pub device_id: DeviceId,
    pub device_key_digest: [u8; 32],
    pub label: String,
}

/// The grant, as the issuing device receives it and seals it to the new device. The secret is
/// never printed.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct DeviceEnrolmentGrant {
    pub grant_id: [u8; 16],
    pub secret: [u8; 32],
    /// Unix milliseconds, by the server's clock.
    pub expires_at_ms: u64,
}

impl std::fmt::Debug for DeviceEnrolmentGrant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DeviceEnrolmentGrant(until {})", self.expires_at_ms)
    }
}

/// What the new device presents, inside its enrolment exchange: the grant's id and secret, and
/// the device and key it was issued for.
#[derive(Clone, PartialEq, Eq)]
pub struct EnrolmentClaim {
    pub grant_id: [u8; 16],
    pub secret: [u8; 32],
    pub device_id: DeviceId,
    pub device_key_digest: [u8; 32],
}

/// What the server keeps of a grant until it is presented.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PendingEnrolment {
    pub grant_id: [u8; 16],
    secret_hash: [u8; 32],
    pub device_id: DeviceId,
    device_key_digest: [u8; 32],
    pub label: String,
    pub expires_at_ms: u64,
}

pub fn device_key_digest(device_key: &[u8]) -> [u8; 32] {
    Sha3_256::digest(device_key).into()
}

fn secret_hash(secret: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(SECRET_DOMAIN);
    hasher.update(secret);
    hasher.finalize().into()
}

/// Equal without a branch per byte.
fn same(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl PendingEnrolment {
    pub(super) fn draw(request: EnrolmentRequest, now_ms: u64) -> (Self, DeviceEnrolmentGrant) {
        let mut grant_id = [0u8; 16];
        let mut secret = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut grant_id);
        rand::thread_rng().fill_bytes(&mut secret);
        let expires_at_ms = now_ms.saturating_add(ENROLMENT_LIFETIME_MS);
        let pending = Self {
            grant_id,
            secret_hash: secret_hash(&secret),
            device_id: request.device_id,
            device_key_digest: request.device_key_digest,
            label: request.label,
            expires_at_ms,
        };
        let grant = DeviceEnrolmentGrant {
            grant_id,
            secret,
            expires_at_ms,
        };
        (pending, grant)
    }

    pub(super) fn live(&self, now_ms: u64) -> bool {
        now_ms < self.expires_at_ms
    }

    /// Whether `claim` is this grant's, for the device and key it was issued to, in time.
    pub(super) fn admits(&self, claim: &EnrolmentClaim, now_ms: u64) -> bool {
        let secret = same(&secret_hash(&claim.secret), &self.secret_hash);
        let key = same(&claim.device_key_digest, &self.device_key_digest);
        secret && key && claim.device_id == self.device_id && self.live(now_ms)
    }
}
