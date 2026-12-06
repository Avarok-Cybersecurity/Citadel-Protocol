//! The enrolment lane's messages: a new device, holding a grant a signed-in device of the account
//! obtained for it, enrols inside a fresh key exchange, and the server adds that exchange's
//! ratchet as the device's bundle beside every other device's.
//!
//! The grant's secret is revealed inside the exchange's channel, where only the server reads it;
//! the server keeps its hash, so a copy of the server's records cannot enrol a device. The device
//! also signs the exchange's channel binding with the ML-DSA-65 key the grant names, so a grant
//! copied out of one exchange cannot be spent in another without that key.

use crate::auth::pq::kem::EncapsulationKey;
use crate::device_cert::DeviceId;
use crate::device_roster::{device_key_digest, EnrolmentClaim};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

const ENROL_SIGNATURE_DOMAIN: &[u8] = b"citadel-device-enrol-v1";

/// C→S, `ENROL_START`, after register STAGE1 in place of STAGE2.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct EnrolStart {
    pub username: String,
    pub grant_id: [u8; 16],
    pub secret: [u8; 32],
    pub device_id: DeviceId,
    /// The device's ML-DSA-65 public key, whose digest the grant is bound to.
    pub device_key: Vec<u8>,
    /// The ML-KEM key the device will sign in with.
    pub sign_in_ek: EncapsulationKey,
    /// The device key's signature over [`EnrolStart::signed_body`].
    pub signature: Vec<u8>,
}

impl std::fmt::Debug for EnrolStart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "EnrolStart({}, ..)", self.username)
    }
}

impl EnrolStart {
    /// What the device key signs: the account, this exchange's channel binding, the grant and
    /// both of the device's keys.
    pub fn signed_body(
        cid: u64,
        channel_binding: &[u8; 32],
        grant_id: &[u8; 16],
        device_id: &DeviceId,
        device_key: &[u8],
        sign_in_ek: &EncapsulationKey,
    ) -> Vec<u8> {
        let mut body = ENROL_SIGNATURE_DOMAIN.to_vec();
        body.push(0);
        body.extend_from_slice(&cid.to_be_bytes());
        body.extend_from_slice(channel_binding);
        body.extend_from_slice(grant_id);
        body.extend_from_slice(device_id);
        body.extend_from_slice(&<[u8; 32]>::from(Sha3_256::digest(device_key)));
        body.extend_from_slice(&sign_in_ek.fingerprint());
        body
    }

    pub fn body(&self, cid: u64, channel_binding: &[u8; 32]) -> Vec<u8> {
        Self::signed_body(
            cid,
            channel_binding,
            &self.grant_id,
            &self.device_id,
            &self.device_key,
            &self.sign_in_ek,
        )
    }

    pub fn claim(&self) -> EnrolmentClaim {
        EnrolmentClaim {
            grant_id: self.grant_id,
            secret: self.secret,
            device_id: self.device_id,
            device_key_digest: device_key_digest(&self.device_key),
        }
    }
}

/// S→C, `ENROL_DONE`: the exchange's ratchet is now this device's bundle.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EnrolDone {
    pub cid: u64,
    /// The account's name as the server keeps it, for the device's new account entry.
    pub full_name: String,
}
