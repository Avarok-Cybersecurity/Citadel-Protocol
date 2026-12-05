//! Whether a device's push wake key is one its account's identity vouches for.
//!
//! A device that wants to be woken while its app is closed registers a push target carrying its
//! ML-KEM-768 wake public key. The server that stores the registration accepts it only when the
//! device's certificate, made by the identity key the account published, names that wake key by
//! its SHA3-256 digest, is for the device registering, and is not revoked by the account's
//! published list. Anything else is refused: an unvouched wake key would let whoever holds the
//! account's session point the account's wakes at a key of their choosing.

use crate::device_cert::{DeviceCertificate, DeviceId, RevocationList};
use sha3::{Digest, Sha3_256};

/// Why a wake key was not accepted for a device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WakeKeyRefusal {
    /// The certificate (or the list) is not signed by the account's identity key.
    BadCertificate(String),
    /// The certificate is for another device than the one registering.
    OtherDevice,
    /// The certificate vouches for no wake key.
    NoWakeKey,
    /// The certificate vouches for another wake key.
    OtherWakeKey,
    /// The account's published list revokes this device.
    Revoked,
}

impl std::fmt::Display for WakeKeyRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadCertificate(why) => write!(f, "the device certificate is not valid: {why}"),
            Self::OtherDevice => f.write_str("the device certificate is for another device"),
            Self::NoWakeKey => f.write_str("the device certificate vouches for no wake key"),
            Self::OtherWakeKey => {
                f.write_str("the device certificate vouches for another wake key")
            }
            Self::Revoked => f.write_str("this device was revoked by its account"),
        }
    }
}

/// The digest a certificate names a wake key by: SHA3-256 of its encoded public key.
pub fn wake_key_digest(wake_key: &[u8]) -> [u8; 32] {
    Sha3_256::digest(wake_key).into()
}

/// Whether `cert`, under `identity_key` and the account's published `revocations`, vouches for
/// `wake_key` as the wake key of `device_id`.
pub fn verify_wake_key(
    cert: &DeviceCertificate,
    identity_key: &[u8],
    revocations: Option<&RevocationList>,
    device_id: &DeviceId,
    wake_key: &[u8],
) -> Result<(), WakeKeyRefusal> {
    cert.verify(identity_key)
        .map_err(|err| WakeKeyRefusal::BadCertificate(err.to_string()))?;
    if &cert.device_id != device_id {
        return Err(WakeKeyRefusal::OtherDevice);
    }
    if let Some(list) = revocations {
        list.verify(identity_key)
            .map_err(|err| WakeKeyRefusal::BadCertificate(err.to_string()))?;
        if list.revokes(device_id) {
            return Err(WakeKeyRefusal::Revoked);
        }
    }
    match cert.wake_key_digest {
        None => Err(WakeKeyRefusal::NoWakeKey),
        Some(digest) if digest == wake_key_digest(wake_key) => Ok(()),
        Some(_) => Err(WakeKeyRefusal::OtherWakeKey),
    }
}

#[cfg(test)]
#[path = "device_cert_wake_tests.rs"]
mod tests;
