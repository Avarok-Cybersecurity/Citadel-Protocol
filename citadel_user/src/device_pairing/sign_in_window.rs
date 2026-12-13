//! A sign-in window: a browser window that pairs only to sign in once (pq-oauth's consent pop-up).
//! Its pairing commits to the app it signs in for, so both short codes authenticate that, and its
//! grant carries the account material and NO device certificate: the window is never a device
//! peers trust, so there is nothing to expire or revoke when it closes.
//!
//! ```text
//! commitment = SHA3-256(PAIRING_DOMAIN ‖ "\0sign-in-window\0" ‖ offer.digest() ‖ u32be(n) ‖ app)
//! ```
//!
//! Its code is version [`SIGN_IN_WINDOW_CODE_VERSION`], so an approver from before sign-in windows
//! refuses the code before fetching anything, rather than certifying the window as a device.

use super::{
    aead, PairingError, PairingKeys, PairingOffer, SealedGrant, GRANT_NONCE, PAIRING_DOMAIN,
};
use chacha20poly1305::aead::{Aead, Payload};
use sha3::{Digest, Sha3_256};

/// The code version a sign-in window's QR code carries.
pub const SIGN_IN_WINDOW_CODE_VERSION: u8 = 2;
/// The longest app name a sign-in window may name, in bytes.
pub const MAX_SIGN_IN_APP_LEN: usize = 64;

/// What the code commits to: the offer's digest, or for a sign-in window that and its app.
pub fn committed_digest(offer: &PairingOffer, sign_in_window: Option<&str>) -> [u8; 32] {
    let Some(app) = sign_in_window else {
        return offer.digest();
    };
    let mut hasher = Sha3_256::new();
    hasher.update(PAIRING_DOMAIN);
    hasher.update(b"\0sign-in-window\0");
    hasher.update(offer.digest());
    hasher.update((app.len() as u32).to_be_bytes());
    hasher.update(app.as_bytes());
    hasher.finalize().into()
}

/// Refuses an app name that is empty, longer than [`MAX_SIGN_IN_APP_LEN`] or holds a control.
pub(crate) fn checked_app(app: &str) -> Result<(), PairingError> {
    let bad = app.trim().is_empty()
        || app.len() > MAX_SIGN_IN_APP_LEN
        || app.chars().any(char::is_control);
    match bad {
        true => Err(PairingError::GrantInvalid(
            "the sign-in window's app name".into(),
        )),
        false => Ok(()),
    }
}

fn aad(digest: &[u8; 32]) -> Vec<u8> {
    [PAIRING_DOMAIN, b"\0sign-in-grant\0", digest].concat()
}

/// `account` sealed for a sign-in window: no certificate, under its own associated data.
pub(crate) fn seal(
    keys: &PairingKeys,
    digest: &[u8; 32],
    account: &[u8],
) -> Result<SealedGrant, PairingError> {
    let payload = Payload {
        msg: account,
        aad: &aad(digest),
    };
    let ciphertext = aead(&keys.grant_key)
        .encrypt((&GRANT_NONCE).into(), payload)
        .map_err(|_| PairingError::GrantUnreadable)?;
    Ok(SealedGrant { ciphertext })
}

/// The account material a sign-in window's grant carries.
pub(crate) fn open(
    keys: &PairingKeys,
    digest: &[u8; 32],
    grant: &SealedGrant,
) -> Result<Vec<u8>, PairingError> {
    let payload = Payload {
        msg: &grant.ciphertext,
        aad: &aad(digest),
    };
    aead(&keys.grant_key)
        .decrypt((&GRANT_NONCE).into(), payload)
        .map_err(|_| PairingError::GrantUnreadable)
}
