//! Approving a new device from one already in use, by QR code.
//!
//! ```text
//! new device                          relay mailbox            approving device (holds identity)
//! JoiningDevice::new  ── PairingOffer ──▶ mailbox(digest) ◀── fetch, check digest against QR
//! shows QR = PairingCode{digest}  ──────────── scanned ───────▶ ApproverPairing::begin
//!                     ◀── PairingHello{identity_key, ML-KEM ct} ──
//! receive_hello: decapsulate          both screens show the same six-digit short code
//! person confirms ─▶ ConfirmedJoin                              person confirms ─▶ ConfirmedApproval
//!                     ◀── SealedGrant = AEAD_k(cert, revocations, account) ──
//! ConfirmedJoin::open ─▶ JoinedDevice
//! ```
//!
//! A PQ offer (an ML-DSA-65 key and an ML-KEM-1024 key, about 3.5 kB) does not fit a QR code
//! (2,953 bytes at most), so the code carries the offer's SHA3-256 digest and the offer travels
//! through the relay: the approving device accepts only the offer whose digest it scanned. The
//! relay sees the offer, the hello and the sealed grant, and can read none of the grant.
//!
//! The short code is derived from the ML-KEM shared secret, the offer and the identity key the
//! hello names, so it matches on both screens only when the new device decapsulated the
//! approver's own ciphertext: a third party that answers the offer first shows a different
//! code. Neither side reaches its confirmed state without the person's confirmation, and only a
//! confirmed state seals or opens a grant. An approver refuses an offer it has paired before
//! ([`UsedOffers`]), and a grant opens only under the pairing it was sealed for.

mod approver;
mod joining;
mod sign_in_window;

pub use approver::{ApproverPairing, ConfirmedApproval, UsedOffers};
pub use joining::{ConfirmedJoin, HeardPairing, JoinedDevice, JoinedSignInWindow, JoiningDevice};
pub use sign_in_window::{committed_digest, MAX_SIGN_IN_APP_LEN, SIGN_IN_WINDOW_CODE_VERSION};

use crate::device_cert::{DeviceCertificate, DeviceId, RevocationList};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

/// The domain every derivation in a pairing is made under.
pub const PAIRING_DOMAIN: &[u8] = b"citadel-device-pairing-v1";
/// The KEM the grant is sealed with.
pub const PAIRING_KEM: citadel_types::crypto::KemAlgorithm =
    citadel_types::crypto::KemAlgorithm::MlKem1024Fips203;
/// How long an offer may be answered, in seconds.
pub const OFFER_LIFETIME_S: u64 = 600;
/// The QR code's format version.
pub const PAIRING_CODE_VERSION: u8 = 1;

/// Why a pairing step refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairingError {
    /// The fetched offer is not the one the QR code commits to.
    OfferMismatch,
    /// The offer is older than [`OFFER_LIFETIME_S`], or from the future.
    OfferExpired,
    /// This offer was already paired.
    Replayed,
    /// The QR code is not a pairing code this version reads.
    MalformedCode,
    /// The KEM step failed (a malformed key or ciphertext).
    Kem(String),
    /// The grant did not open under this pairing's key.
    GrantUnreadable,
    /// The grant opened but does not certify this device under the identity the hello named.
    GrantInvalid(String),
    /// A sign-in window's code, offer or grant met a step for a device's, or the reverse.
    WrongKind,
}

impl std::fmt::Display for PairingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self, f)
    }
}

/// What the new device publishes in the mailbox.
#[derive(Clone, Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct PairingOffer {
    pub device_id: DeviceId,
    /// The new device's ML-DSA-65 verifying key, the one to certify.
    pub device_key: Vec<u8>,
    /// An ML-KEM-1024 encapsulation key used for this pairing only.
    pub kem_key: Vec<u8>,
    /// Makes every offer distinct; the approver refuses one it has seen.
    pub nonce: [u8; 32],
    pub created_at_s: u64,
    /// SHA3-256 of the new device's push wake key, for the certificate to vouch for, if it has one.
    pub wake_key_digest: Option<[u8; 32]>,
}

impl PairingOffer {
    /// The commitment the QR code carries, and the mailbox the offer is published under.
    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = Sha3_256::new();
        hasher.update(PAIRING_DOMAIN);
        hasher.update(b"\0offer\0");
        hasher.update(self.device_id);
        hasher.update((self.device_key.len() as u32).to_be_bytes());
        hasher.update(&self.device_key);
        hasher.update((self.kem_key.len() as u32).to_be_bytes());
        hasher.update(&self.kem_key);
        hasher.update(self.nonce);
        hasher.update(self.created_at_s.to_be_bytes());
        match &self.wake_key_digest {
            None => hasher.update([0u8]),
            Some(digest) => {
                hasher.update([1u8]);
                hasher.update(digest);
            }
        }
        hasher.finalize().into()
    }
}

/// What the QR code shows: a version byte and the digest the pairing commits to. Version 1 is a
/// device's offer ([`PairingOffer::digest`]); version [`SIGN_IN_WINDOW_CODE_VERSION`] a sign-in
/// window's ([`committed_digest`]), which a reader of version 1 alone refuses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PairingCode {
    pub offer_digest: [u8; 32],
    pub sign_in_window: bool,
}

impl PairingCode {
    pub fn to_bytes(&self) -> Vec<u8> {
        let version = match self.sign_in_window {
            false => PAIRING_CODE_VERSION,
            true => SIGN_IN_WINDOW_CODE_VERSION,
        };
        let mut bytes = vec![version];
        bytes.extend_from_slice(&self.offer_digest);
        bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PairingError> {
        let (sign_in_window, digest) = match bytes {
            [PAIRING_CODE_VERSION, digest @ ..] => (false, digest),
            [SIGN_IN_WINDOW_CODE_VERSION, digest @ ..] => (true, digest),
            _ => return Err(PairingError::MalformedCode),
        };
        Ok(Self {
            offer_digest: digest.try_into().map_err(|_| PairingError::MalformedCode)?,
            sign_in_window,
        })
    }
}

/// The approver's answer to an offer: who is approving, and the KEM ciphertext.
#[derive(Clone, Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct PairingHello {
    pub identity_key: Vec<u8>,
    pub kem_ciphertext: Vec<u8>,
}

/// What the approver sends once both people confirmed: the AEAD-sealed [`GrantContents`].
#[derive(Clone, Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct SealedGrant {
    pub ciphertext: Vec<u8>,
}

/// What a grant carries to the new device.
#[derive(Clone, Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct GrantContents {
    pub certificate: DeviceCertificate,
    /// The account's current revocation list, if it has revoked any device.
    pub revocations: Option<RevocationList>,
    /// The application's account material, opaque here.
    pub account: Vec<u8>,
}

/// The pairing's keys, from the ML-KEM shared secret, bound to the offer and the identity.
pub(crate) struct PairingKeys {
    pub(crate) grant_key: Zeroizing<[u8; 32]>,
    pub(crate) short_code: String,
}

pub(crate) fn derive(
    shared: &[u8; 32],
    offer_digest: &[u8; 32],
    hello: &PairingHello,
) -> PairingKeys {
    let mut salt = Sha3_256::new();
    salt.update(offer_digest);
    salt.update(Sha3_256::digest(&hello.identity_key));
    salt.update(Sha3_256::digest(&hello.kem_ciphertext));
    let hkdf = Hkdf::<Sha3_256>::new(Some(&salt.finalize()), shared);
    let mut grant_key = Zeroizing::new([0u8; 32]);
    let mut code = [0u8; 8];
    let expanded = hkdf
        .expand(&[PAIRING_DOMAIN, b" grant"].concat(), grant_key.as_mut())
        .and_then(|_| hkdf.expand(&[PAIRING_DOMAIN, b" short-code"].concat(), &mut code));
    expanded.unwrap_or_else(|_| unreachable!("32 and 8 bytes are valid HKDF-SHA3-256 lengths"));
    PairingKeys {
        grant_key,
        short_code: format!("{:06}", u64::from_be_bytes(code) % 1_000_000),
    }
}

/// The grant's associated data: the offer it answers.
pub(crate) fn grant_aad(offer_digest: &[u8; 32]) -> Vec<u8> {
    [PAIRING_DOMAIN, b"\0grant\0", offer_digest].concat()
}

/// ChaCha20-Poly1305 under the single-use grant key; the nonce is fixed because the key is used
/// once.
pub(crate) fn aead(key: &[u8; 32]) -> chacha20poly1305::ChaCha20Poly1305 {
    use chacha20poly1305::KeyInit;
    chacha20poly1305::ChaCha20Poly1305::new(key.into())
}

pub(crate) const GRANT_NONCE: [u8; 12] = [0; 12];

/// `contents` sealed under the pairing's grant key, bound to the offer.
pub(crate) fn seal_contents(
    keys: &PairingKeys,
    offer_digest: &[u8; 32],
    contents: &GrantContents,
) -> Result<SealedGrant, PairingError> {
    use crate::serialization::SyncIO;
    use chacha20poly1305::aead::{Aead, Payload};
    let plaintext = contents
        .serialize_to_vector()
        .map_err(|err| PairingError::GrantInvalid(err.into_string()))?;
    let aad = grant_aad(offer_digest);
    let ciphertext = aead(&keys.grant_key)
        .encrypt(
            (&GRANT_NONCE).into(),
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| PairingError::GrantUnreadable)?;
    Ok(SealedGrant { ciphertext })
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
#[cfg(test)]
mod tests_sign_in_window;
