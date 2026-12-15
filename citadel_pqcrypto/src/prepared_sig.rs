//! Signature keys decoded once and kept. Decoding an ML-DSA-65 key expands its public matrix
//! (SHAKE-heavy): about a quarter of a sign and half of a verify. A key that signs or verifies more
//! than once is decoded here once. The decoded signing key is wiped when it drops (ml-dsa's
//! `zeroize`), as the encoded one is.
use citadel_types::crypto::SigAlgorithm;
use citadel_types::errors::Error;
use ml_dsa::{ExpandedSigningKey, MlDsa65, VerifyingKey};
use zeroize::Zeroizing;

/// A signing key ready to sign: decoded once for ML-DSA-65, and the encoding for any algorithm
/// whose decode is not worth keeping.
#[derive(Clone)]
pub struct PreparedSigningKey(Signer);

#[derive(Clone)]
enum Signer {
    MlDsa65(Box<ExpandedSigningKey<MlDsa65>>),
    Encoded(SigAlgorithm, Zeroizing<Vec<u8>>),
}

/// A verifying key ready to verify, decoded once for ML-DSA-65.
#[derive(Clone)]
pub struct PreparedVerifyingKey(Verifier);

#[derive(Clone)]
enum Verifier {
    MlDsa65(Box<VerifyingKey<MlDsa65>>),
    Encoded(SigAlgorithm, Vec<u8>),
}

impl PreparedSigningKey {
    /// Decodes `secret_key`, the encoding [`crate::functions::signature_sign`] takes. A malformed
    /// key is refused here rather than at the first signature.
    pub fn from_encoded(secret_key: &[u8], sig_alg: SigAlgorithm) -> Result<Self, Error> {
        match sig_alg {
            SigAlgorithm::MlDsa65 => crate::ml_dsa65::decode_signing_key(secret_key)
                .map(|key| Self(Signer::MlDsa65(Box::new(key)))),
            SigAlgorithm::FnDsa512 => Ok(Self(Signer::Encoded(
                sig_alg,
                Zeroizing::new(secret_key.to_vec()),
            ))),
            SigAlgorithm::None => Err(citadel_io::error!(citadel_io::ErrorCode::SigNoneSelected)),
        }
    }

    pub(crate) fn from_ml_dsa65(key: ExpandedSigningKey<MlDsa65>) -> Self {
        Self(Signer::MlDsa65(Box::new(key)))
    }

    /// The same signature [`crate::functions::signature_sign`] makes with the encoded key.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        match &self.0 {
            Signer::MlDsa65(key) => Ok(crate::ml_dsa65::sign_with(key, message)),
            Signer::Encoded(alg, key) => {
                crate::functions::signature_sign(message, key.as_slice(), *alg)
            }
        }
    }
}

impl PreparedVerifyingKey {
    /// Decodes `public_key`, the encoding [`crate::functions::signature_verify`] takes.
    pub fn from_encoded(public_key: &[u8], sig_alg: SigAlgorithm) -> Result<Self, Error> {
        match sig_alg {
            SigAlgorithm::MlDsa65 => crate::ml_dsa65::decode_verifying_key(public_key)
                .map(|key| Self(Verifier::MlDsa65(Box::new(key)))),
            SigAlgorithm::FnDsa512 => Ok(Self(Verifier::Encoded(sig_alg, public_key.to_vec()))),
            SigAlgorithm::None => Err(citadel_io::error!(citadel_io::ErrorCode::SigNoneSelected)),
        }
    }

    /// Accepts exactly what [`crate::functions::signature_verify`] accepts for the encoded key.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), Error> {
        match &self.0 {
            Verifier::MlDsa65(key) => crate::ml_dsa65::verify_with(key, message, signature),
            Verifier::Encoded(alg, key) => {
                crate::functions::signature_verify(message, signature, key.as_slice(), *alg)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::functions::{signature_keypair, signature_sign, signature_verify};

    /// The prepared keys sign and verify exactly as the encoded-key functions do, in both
    /// directions, and refuse what they refuse.
    #[test]
    fn prepared_keys_agree_with_the_encoded_path() {
        for alg in [SigAlgorithm::MlDsa65, SigAlgorithm::FnDsa512] {
            let (pk, sk) = signature_keypair(alg).unwrap();
            let signer = PreparedSigningKey::from_encoded(&sk, alg).unwrap();
            let verifier = PreparedVerifyingKey::from_encoded(&pk, alg).unwrap();
            let msg = b"prepared once, used many times";

            let sig = signer.sign(msg).unwrap();
            signature_verify(msg, &sig, pk.as_slice(), alg).unwrap();
            verifier.verify(msg, &sig).unwrap();
            let legacy = signature_sign(msg, sk.as_slice(), alg).unwrap();
            verifier.verify(msg, &legacy).unwrap();
            if alg == SigAlgorithm::MlDsa65 {
                assert_eq!(sig, legacy, "ML-DSA signing here is deterministic");
            }

            let mut bad = sig.clone();
            bad[7] ^= 1;
            assert!(verifier.verify(msg, &bad).is_err());
            assert!(verifier.verify(b"another message", &sig).is_err());
            assert!(verifier.verify(msg, &sig[..sig.len() - 1]).is_err());
            let (other_pk, _) = signature_keypair(alg).unwrap();
            let other = PreparedVerifyingKey::from_encoded(&other_pk, alg).unwrap();
            assert!(other.verify(msg, &sig).is_err());
        }
    }

    #[test]
    fn malformed_ml_dsa_keys_are_refused_at_decode() {
        let (pk, sk) = signature_keypair(SigAlgorithm::MlDsa65).unwrap();
        assert!(PreparedSigningKey::from_encoded(&sk[1..], SigAlgorithm::MlDsa65).is_err());
        assert!(PreparedVerifyingKey::from_encoded(&pk[1..], SigAlgorithm::MlDsa65).is_err());
        assert!(PreparedSigningKey::from_encoded(&sk, SigAlgorithm::None).is_err());
    }

    /// ml-dsa's decode panics on an out-of-range s1/s2 coefficient; ours refuses the key instead,
    /// whether it is prepared or used to sign directly. The first s1 and the last s2 byte, each
    /// nibble.
    #[test]
    fn an_out_of_range_secret_coefficient_is_refused_not_a_panic() {
        let (_, sk) = signature_keypair(SigAlgorithm::MlDsa65).unwrap();
        for (idx, value) in [(128usize, 0x09u8), (128, 0x90), (128 + 11 * 128 - 1, 0xF0)] {
            let mut bad = sk.to_vec();
            bad[idx] = value;
            assert!(PreparedSigningKey::from_encoded(&bad, SigAlgorithm::MlDsa65).is_err());
            assert!(signature_sign(b"m", &bad, SigAlgorithm::MlDsa65).is_err());
        }
        let mut edge = sk.to_vec();
        edge[128] = 0x88;
        assert!(PreparedSigningKey::from_encoded(&edge, SigAlgorithm::MlDsa65).is_ok());
    }

    #[test]
    fn the_decoded_signing_key_is_wiped_on_drop() {
        fn wiped_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        wiped_on_drop::<ExpandedSigningKey<MlDsa65>>();
    }
}
