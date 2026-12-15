//! Each leaf signs what it sends with an ML-DSA-65 key of its own.
//!
//! The key is reproduced from the leaf secret the member drew for its KeyPackage, so nothing new is
//! stored, and its verifying key travels in the leaf (`LeafNode::sig_public`), where every member
//! reads it. The epoch's encryption secret is shared by every member; this key is not, so a frame
//! verifies only for the member whose leaf it names.
//!
//! ```text
//! seed = BLAKE3-derive-key("citadel-treekem-leaf-signature-v1", leaf_secret)
//! sig  = ML-DSA-65.Sign(sk, "citadel-treekem-frame-v1" ‖ 0x00 ‖ u64be(epoch) ‖ u32be(sender)
//!                           ‖ u64be(incarnation) ‖ u32be(generation) ‖ body)
//! ```

use crate::crypto::Secret;
use crate::tree::math::LeafIndex;
use citadel_pqcrypto::{PreparedSigningKey, PreparedVerifyingKey};
use citadel_types::crypto::SigAlgorithm;
use citadel_types::errors::Error;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

const FRAME_DOMAIN: &[u8] = b"citadel-treekem-frame-v1";

/// A leaf's signing key: its expanded ML-DSA-65 encoding, which an export carries, wiped on drop,
/// and the same key decoded once, so signing a frame does not decode it again.
#[derive(Clone)]
pub struct LeafSigningKey {
    encoded: Zeroizing<Vec<u8>>,
    prepared: PreparedSigningKey,
}

impl LeafSigningKey {
    /// A key read back from its encoding; a malformed one is refused.
    pub fn from_encoded(encoded: Zeroizing<Vec<u8>>) -> Result<Self, Error> {
        let prepared = PreparedSigningKey::from_encoded(&encoded, SigAlgorithm::MlDsa65)?;
        Ok(Self { encoded, prepared })
    }

    /// The expanded ML-DSA-65 encoding.
    pub fn encoded(&self) -> &[u8] {
        &self.encoded
    }
}

/// The verifying and signing key of the leaf whose secret is `leaf_secret`.
pub fn leaf_signature_keys(leaf_secret: &Secret) -> (Vec<u8>, LeafSigningKey) {
    let mut seed = blake3::derive_key("citadel-treekem-leaf-signature-v1", leaf_secret);
    let (public, encoded, prepared) = citadel_pqcrypto::ml_dsa65_prepared_keypair_from_seed(&seed);
    zeroize::Zeroize::zeroize(&mut seed);
    (public, LeafSigningKey { encoded, prepared })
}

/// The most senders whose decoded verifying keys a member keeps (each holds its expanded matrix,
/// about 30 KiB). Past it the cache starts over; a frame from an evicted sender decodes again.
const VERIFIER_CACHE_LEAVES: usize = 256;

/// The verifying keys of the leaves this member has checked frames from, decoded once each. An
/// entry answers only while its leaf still carries the key it was decoded from, so a replaced leaf
/// is decoded afresh.
#[derive(Default)]
pub(crate) struct VerifierCache(Mutex<VerifierMap>);

/// Each leaf's encoded key, and that key decoded.
type VerifierMap = HashMap<LeafIndex, (Vec<u8>, Arc<PreparedVerifyingKey>)>;

impl Clone for VerifierCache {
    fn clone(&self) -> Self {
        Self(Mutex::new(self.entries().clone()))
    }
}

impl VerifierCache {
    fn entries(&self) -> std::sync::MutexGuard<'_, VerifierMap> {
        // A panic while the lock was held cannot leave a wrong key in the map: an entry is
        // inserted whole, and every entry is checked against the leaf's current key on use.
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn verifier(
        &self,
        leaf: LeafIndex,
        sig_public: &[u8],
    ) -> Result<Arc<PreparedVerifyingKey>, Error> {
        if let Some((key, verifier)) = self.entries().get(&leaf) {
            if key.as_slice() == sig_public {
                return Ok(verifier.clone());
            }
        }
        let verifier = Arc::new(PreparedVerifyingKey::from_encoded(
            sig_public,
            SigAlgorithm::MlDsa65,
        )?);
        let mut entries = self.entries();
        if entries.len() >= VERIFIER_CACHE_LEAVES && !entries.contains_key(&leaf) {
            entries.clear();
        }
        entries.insert(leaf, (sig_public.to_vec(), verifier.clone()));
        Ok(verifier)
    }
}

/// Where a frame sits in its sender's stream: unique per frame a sender ever signs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FrameId {
    pub epoch: u64,
    pub sender: u32,
    pub incarnation: u64,
    pub generation: u32,
}

fn frame_message(frame: FrameId, body: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(FRAME_DOMAIN.len() + 1 + 24 + body.len());
    message.extend_from_slice(FRAME_DOMAIN);
    message.push(0);
    message.extend_from_slice(&frame.epoch.to_be_bytes());
    message.extend_from_slice(&frame.sender.to_be_bytes());
    message.extend_from_slice(&frame.incarnation.to_be_bytes());
    message.extend_from_slice(&frame.generation.to_be_bytes());
    message.extend_from_slice(body);
    message
}

pub(crate) fn sign_frame(
    key: &LeafSigningKey,
    frame: FrameId,
    body: &[u8],
) -> Result<Vec<u8>, Error> {
    key.prepared.sign(&frame_message(frame, body))
}

/// Checks `signature` under `sig_public`, the key of the leaf the frame names, decoding that key
/// through `verifiers`.
pub(crate) fn verify_frame(
    verifiers: &VerifierCache,
    sig_public: &[u8],
    frame: FrameId,
    body: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    let not_signed = || Error::generic("treekem: the frame is not signed by its sender's leaf");
    let verifier = verifiers
        .verifier(frame.sender, sig_public)
        .map_err(|_| not_signed())?;
    verifier
        .verify(&frame_message(frame, body), signature)
        .map_err(|_| not_signed())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(sender: LeafIndex) -> FrameId {
        FrameId {
            epoch: 1,
            sender,
            incarnation: 0,
            generation: 0,
        }
    }

    /// A cached key answers only for the key it was decoded from: once a leaf carries a new key,
    /// a frame signed under the old one is refused, and one under the new key accepted.
    #[test]
    fn a_replaced_leaf_key_is_not_answered_from_the_cache() {
        let (old_public, old_signer) = leaf_signature_keys(&[1u8; 32]);
        let (new_public, new_signer) = leaf_signature_keys(&[2u8; 32]);
        let cache = VerifierCache::default();
        let old_sig = sign_frame(&old_signer, frame(3), b"body").unwrap();
        verify_frame(&cache, &old_public, frame(3), b"body", &old_sig).unwrap();

        assert!(verify_frame(&cache, &new_public, frame(3), b"body", &old_sig).is_err());
        let new_sig = sign_frame(&new_signer, frame(3), b"body").unwrap();
        verify_frame(&cache, &new_public, frame(3), b"body", &new_sig).unwrap();
        assert!(verify_frame(&cache, &new_public, frame(4), b"body", &new_sig).is_err());
    }

    /// A full cache starts over rather than growing; every sender still verifies.
    #[test]
    fn the_cache_is_bounded() {
        let (public, signer) = leaf_signature_keys(&[5u8; 32]);
        let cache = VerifierCache::default();
        for leaf in 0..(VERIFIER_CACHE_LEAVES as LeafIndex + 3) {
            let sig = sign_frame(&signer, frame(leaf), b"b").unwrap();
            verify_frame(&cache, &public, frame(leaf), b"b", &sig).unwrap();
            assert!(cache.entries().len() <= VERIFIER_CACHE_LEAVES);
        }
    }

    #[test]
    fn a_signing_key_survives_its_encoding() {
        let (public, signer) = leaf_signature_keys(&[9u8; 32]);
        let again =
            LeafSigningKey::from_encoded(Zeroizing::new(signer.encoded().to_vec())).unwrap();
        let sig = sign_frame(&again, frame(0), b"x").unwrap();
        verify_frame(&VerifierCache::default(), &public, frame(0), b"x", &sig).unwrap();
        assert_eq!(sig, sign_frame(&signer, frame(0), b"x").unwrap());
    }
}
