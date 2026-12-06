//! A [`ResumeCredential`] as a device keeps it between runs: an agent in a browser tab is a new
//! process at every reload, and its sessions come back only if their credentials do.
//!
//! Fixed width, versioned: `STORED_VERSION ‖ grant body ‖ MAC ‖ device seed ‖ server_ahead_ms`.
//! The bytes are as secret as the credential (the seed signs a resume by itself until it
//! expires), so they are returned zeroizing, and whoever stores them decides where. Decoding
//! checks that the seed is the key the grant names, so a record damaged or spliced from two
//! credentials is refused rather than presented.

use super::{DeviceKey, ResumeCredential};
use crate::auth::pq::kem::SEED_LEN;
use crate::auth::pq::resume::{ResumeGrant, ResumeGrantBody};
use crate::misc::AccountError;
use citadel_io::{error, ErrorCode};
use zeroize::Zeroizing;

/// The layout below. A change of layout is a new version, and an old one is refused by name.
pub const STORED_VERSION: u8 = 1;
const BODY_LEN: usize = 1 + 8 + 8 + 8 + 32 + 32;
/// The stored length of a credential.
pub const STORED_LEN: usize = 1 + BODY_LEN + 32 + SEED_LEN + 8;

fn malformed(what: &'static str) -> AccountError {
    error!(ErrorCode::PqSignInMalformed, what)
}

/// Splits `n` bytes off the front of `rest`.
fn take<'a>(rest: &mut &'a [u8], n: usize) -> &'a [u8] {
    let (head, tail) = rest.split_at(n);
    *rest = tail;
    head
}

fn u64_of(bytes: &[u8]) -> u64 {
    u64::from_be_bytes(bytes.try_into().expect("8 bytes"))
}

fn array32(bytes: &[u8]) -> [u8; 32] {
    bytes.try_into().expect("32 bytes")
}

impl ResumeCredential {
    /// The credential, to keep until the next run. Secret: see the module note.
    pub fn to_stored(&self) -> Zeroizing<Vec<u8>> {
        let body = &self.grant.body;
        let mut out = Zeroizing::new(Vec::with_capacity(STORED_LEN));
        out.push(STORED_VERSION);
        out.push(body.version);
        out.extend_from_slice(&body.cid.to_be_bytes());
        out.extend_from_slice(&body.issued_at_utc.to_be_bytes());
        out.extend_from_slice(&body.valid_until_utc.to_be_bytes());
        out.extend_from_slice(&body.state_hash);
        out.extend_from_slice(&body.device_fpr);
        out.extend_from_slice(&self.grant.mac);
        out.extend_from_slice(self.device.0.as_ref().as_ref());
        out.extend_from_slice(&self.server_ahead_ms.to_be_bytes());
        out
    }

    /// A credential [`to_stored`](Self::to_stored) wrote, refused when it is not exactly that.
    pub fn from_stored(stored: &[u8]) -> Result<Self, AccountError> {
        if stored.len() != STORED_LEN {
            return Err(malformed("a stored resume credential of the wrong length"));
        }
        let mut rest = stored;
        if take(&mut rest, 1)[0] != STORED_VERSION {
            return Err(malformed("a stored resume credential of another version"));
        }
        let body = ResumeGrantBody {
            version: take(&mut rest, 1)[0],
            cid: u64_of(take(&mut rest, 8)),
            issued_at_utc: u64_of(take(&mut rest, 8)),
            valid_until_utc: u64_of(take(&mut rest, 8)),
            state_hash: array32(take(&mut rest, 32)),
            device_fpr: array32(take(&mut rest, 32)),
        };
        let mac = array32(take(&mut rest, 32));
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        seed.copy_from_slice(take(&mut rest, SEED_LEN));
        let server_ahead_ms = i64::from_be_bytes(take(&mut rest, 8).try_into().expect("8 bytes"));
        let device = DeviceKey::from_seed(*seed);
        if device.keypair()?.encapsulation_key().fingerprint() != body.device_fpr {
            return Err(malformed(
                "a stored resume credential whose key is not its grant's",
            ));
        }
        Ok(Self {
            grant: Box::new(ResumeGrant { body, mac }),
            device,
            server_ahead_ms,
        })
    }
}
