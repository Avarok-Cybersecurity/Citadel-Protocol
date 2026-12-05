//! A certified device's side of a signed key exchange (see `kex_auth`'s module docs): the bytes it
//! signs, bound to the identity it speaks for and the certificate it presents.

use super::kex_auth::{KexAuth, KEX_DEVICE_DOMAIN};
use citadel_user::account_signing_key::AccountSigningKey;
use citadel_user::device_cert::{DeviceCertificate, RevocationList};
use sha3::{Digest, Sha3_256};

/// `KEX_DEVICE_DOMAIN ‖ 0x00 ‖ SHA3-256(identity_key) ‖ SHA3-256(cert.signature) ‖ body`: the
/// bytes a certified device signs.
pub fn device_transcript_message(
    body: &[u8],
    identity_key: &[u8],
    certificate: &DeviceCertificate,
) -> Vec<u8> {
    let mut message = Vec::with_capacity(KEX_DEVICE_DOMAIN.len() + 1 + 64 + body.len());
    message.extend_from_slice(KEX_DEVICE_DOMAIN);
    message.push(0);
    message.extend_from_slice(&Sha3_256::digest(identity_key));
    message.extend_from_slice(&Sha3_256::digest(&certificate.signature));
    message.extend_from_slice(body);
    message
}

impl KexAuth {
    /// A certified device's signature, by `device_key`, for `identity_key`: what
    /// [`super::kex_auth::P2pKexIdentity::sign`] returns on a device the identity approved.
    pub fn sign_as_device(
        device_key: &AccountSigningKey,
        identity_key: Vec<u8>,
        certificate: DeviceCertificate,
        revocations: Option<RevocationList>,
        body: &[u8],
    ) -> Self {
        let message = device_transcript_message(body, &identity_key, &certificate);
        Self {
            signature: device_key.sign(&message),
            identity_key,
            device: Some(certificate),
            revocations,
        }
    }
}
