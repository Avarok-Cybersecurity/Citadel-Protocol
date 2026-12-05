//! Whether a device's mailbox key is one its account's identity stands behind.
//!
//! A device publishes the key senders seal its mailbox items to. A server, and every sender
//! reading the server's directory, accepts it only when the device's own ML-DSA-65 key signed it
//! and the account's identity key certified that device key: the device's
//! [`DeviceCertificate`] verifies under the identity key, is for the device publishing, and the
//! account's published list does not revoke it. A server cannot substitute a key, because it
//! holds no device key; a session cannot publish for another device, because the certificate
//! names the device.
//!
//! ```text
//! body = "citadel-mailbox-key-v1" ‖ 0x00 ‖ identity_key ‖ device_id ‖ mailbox_key
//! ```
//!
//! The identity key is in the signed bytes, so a key published under one account is never one
//! under another. The encoding is bincode (the SDK's types are the format), bounded on read.

use crate::account_signing_key::AccountSigningKey;
use crate::device_cert::{verify_device_signature, DeviceCertificate, DeviceId, RevocationList};
use crate::serialization::SyncIO;
use serde::{Deserialize, Serialize};

/// The domain every mailbox key is signed under.
pub const MAILBOX_KEY_DOMAIN: &[u8] = b"citadel-mailbox-key-v1";

/// Why a published mailbox key was not accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MailboxKeyRefusal {
    /// The bytes are not a published mailbox key.
    Malformed,
    /// The certificate (or the list) is not signed by the account's identity key.
    BadCertificate(String),
    /// The certificate is for another device than the one publishing.
    OtherDevice,
    /// The account's published list revokes this device.
    Revoked,
    /// The certified device key did not sign this mailbox key.
    BadSignature(String),
}

impl std::fmt::Display for MailboxKeyRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed => f.write_str("not a published mailbox key"),
            Self::BadCertificate(why) => write!(f, "the device certificate is not valid: {why}"),
            Self::OtherDevice => f.write_str("the device certificate is for another device"),
            Self::Revoked => f.write_str("this device was revoked by its account"),
            Self::BadSignature(why) => write!(f, "the device did not sign this key: {why}"),
        }
    }
}

/// A mailbox key, the device's signature over it, and the certificate for the signing key.
#[derive(Clone, Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct PublishedMailboxKey {
    pub mailbox_key: Vec<u8>,
    pub certificate: DeviceCertificate,
    /// The certified device key's signature over the body (module docs).
    pub signature: Vec<u8>,
}

impl PublishedMailboxKey {
    /// The bytes the device key signs (module docs).
    pub fn body(identity_key: &[u8], device_id: &DeviceId, mailbox_key: &[u8]) -> Vec<u8> {
        let mut body = Vec::with_capacity(MAILBOX_KEY_DOMAIN.len() + 1 + identity_key.len() + 16);
        body.extend_from_slice(MAILBOX_KEY_DOMAIN);
        body.push(0);
        body.extend_from_slice(identity_key);
        body.extend_from_slice(device_id);
        body.extend_from_slice(mailbox_key);
        body
    }

    /// `mailbox_key`, signed by `device_key`, the key `certificate` certifies under
    /// `identity_key`.
    pub fn sign(
        device_key: &AccountSigningKey,
        identity_key: &[u8],
        certificate: DeviceCertificate,
        mailbox_key: Vec<u8>,
    ) -> Self {
        let body = Self::body(identity_key, &certificate.device_id, &mailbox_key);
        Self {
            signature: device_key.sign(&body),
            mailbox_key,
            certificate,
        }
    }

    /// Whether this is `device_id`'s key under `identity_key` and the account's published
    /// `revocations`.
    pub fn verify(
        &self,
        identity_key: &[u8],
        revocations: Option<&RevocationList>,
        device_id: &DeviceId,
    ) -> Result<(), MailboxKeyRefusal> {
        let cert = &self.certificate;
        cert.verify(identity_key)
            .map_err(|err| MailboxKeyRefusal::BadCertificate(err.to_string()))?;
        if &cert.device_id != device_id {
            return Err(MailboxKeyRefusal::OtherDevice);
        }
        if let Some(list) = revocations {
            list.verify(identity_key)
                .map_err(|err| MailboxKeyRefusal::BadCertificate(err.to_string()))?;
            if list.revokes(device_id) {
                return Err(MailboxKeyRefusal::Revoked);
            }
        }
        let body = Self::body(identity_key, device_id, &self.mailbox_key);
        verify_device_signature(&cert.device_key, body, &self.signature)
            .map_err(|err| MailboxKeyRefusal::BadSignature(err.to_string()))
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, MailboxKeyRefusal> {
        self.serialize_to_vector()
            .map_err(|_| MailboxKeyRefusal::Malformed)
    }

    /// Bounded by the input's length, so a hostile length prefix allocates nothing.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, MailboxKeyRefusal> {
        Self::deserialize_from_vector(bytes).map_err(|_| MailboxKeyRefusal::Malformed)
    }
}

#[cfg(test)]
#[path = "device_cert_mailbox_tests.rs"]
mod tests;
