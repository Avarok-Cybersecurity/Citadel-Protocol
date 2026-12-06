//! The account's own long-lived ML-DSA-65 signing key, held in the client's account record.
//!
//! Drawn on the client when the account registers and stored with it; the secret never leaves
//! the client, and the server never holds one. An account registered before the key existed gets
//! one the first time it is asked for ([`crate::account_manager::AccountManager::p2p_signing_key`]).
//!
//! It signs the account's side of a P2P key exchange (`citadel_proto::proto::peer::kex_auth`,
//! under the domain `"citadel-p2p-kex-v1"`, or `"citadel-p2p-kex-v2"` as a certified device), so a
//! peer can pin it and a relaying server cannot substitute keys; and, as the account's identity
//! key, the certificates and revocation lists of its other devices (`crate::device_cert`, each
//! under its own domain). It signs nothing else. It is
//! independent of the static auxiliary ratchet's signature keypair, which exists only for an
//! account registered with a signature algorithm, and may not be ML-DSA-65.
//!
//! A stored key that no longer decodes is replaced, and the replacement is logged at error level
//! with the account's CID (`account_signing_key_slot.rs`); a record from before the key gets one
//! quietly.
//!
//! Each device holds its own account record, so each device has its own key. The first device's
//! key is the account's identity; another device shows as that identity once the identity has
//! certified its key (`crate::device_pairing`), and as a changed key until then.

use citadel_io::RngCore;
use citadel_types::crypto::SigAlgorithm;
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::Zeroize;

/// Bytes of the seed the key is expanded from (FIPS 204 `ξ`).
pub const ACCOUNT_SIGNING_SEED_LEN: usize = 32;

/// The key, stored as its 32-byte seed and expanded on use. Wiped on drop.
#[derive(Clone, Serialize, Deserialize)]
pub struct AccountSigningKey {
    seed: [u8; ACCOUNT_SIGNING_SEED_LEN],
}

impl Drop for AccountSigningKey {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl fmt::Debug for AccountSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccountSigningKey(<redacted>)")
    }
}

impl AccountSigningKey {
    /// A new key from the OS-seeded CSPRNG.
    pub fn generate() -> Self {
        let mut seed = [0u8; ACCOUNT_SIGNING_SEED_LEN];
        citadel_io::thread_rng().fill_bytes(&mut seed);
        let key = Self { seed };
        seed.zeroize();
        key
    }

    /// The key expanded from `seed`; for tests and known answers.
    pub fn from_seed(seed: [u8; ACCOUNT_SIGNING_SEED_LEN]) -> Self {
        Self { seed }
    }

    /// The encoded ML-DSA-65 verifying key (1952 bytes).
    pub fn public_key(&self) -> Vec<u8> {
        citadel_pqcrypto::ml_dsa65_keypair_from_seed(&self.seed).0
    }

    /// ML-DSA-65 (pure, empty context) over `message`, which the caller domain-separates.
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        let (_, secret) = citadel_pqcrypto::ml_dsa65_keypair_from_seed(&self.seed);
        citadel_pqcrypto::signature_sign(message, secret.as_slice(), SigAlgorithm::MlDsa65)
            .unwrap_or_else(|_| unreachable!("a key expanded from a seed is a valid ML-DSA-65 key"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_signs_what_its_public_key_verifies() {
        let key = AccountSigningKey::from_seed([3; 32]);
        let signature = key.sign(b"message");
        let public = key.public_key();
        assert!(citadel_pqcrypto::signature_verify(
            b"message",
            &signature,
            &public,
            SigAlgorithm::MlDsa65
        )
        .is_ok());
        assert!(citadel_pqcrypto::signature_verify(
            b"other",
            &signature,
            &public,
            SigAlgorithm::MlDsa65
        )
        .is_err());
    }

    #[test]
    fn two_generated_keys_differ() {
        let (a, b) = (AccountSigningKey::generate(), AccountSigningKey::generate());
        assert_ne!(a.public_key(), b.public_key());
    }
}
