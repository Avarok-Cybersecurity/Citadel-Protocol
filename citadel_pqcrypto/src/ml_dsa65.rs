//! ML-DSA-65 keys decoded from their encodings, and signing and verifying with decoded keys.
use citadel_types::errors::Error;

/// FIPS 204 Alg. 25 skDecode of the 4032-byte expanded secret key, our persisted and on-wire
/// form. ml-dsa 0.1 made the 32-byte seed the canonical `SigningKey` and deprecated the
/// expanded form; switching to seeds would be a breaking format change.
pub(crate) fn decode_signing_key(
    sk_bytes: &[u8],
) -> Result<ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa65>, Error> {
    use ml_dsa::{ExpandedSigningKey, ExpandedSigningKeyBytes, MlDsa65};
    let malformed = || {
        citadel_io::error!(
            citadel_io::ErrorCode::SigKeyDeserializeFailed,
            "ML-DSA",
            "secret key"
        )
    };
    let encoded_sk =
        ExpandedSigningKeyBytes::<MlDsa65>::try_from(sk_bytes).map_err(|_| malformed())?;
    // ml-dsa's skDecode asserts (panics) on an out-of-range s1 or s2 coefficient.
    if !secret_vectors_in_range(sk_bytes) {
        return Err(malformed());
    }
    #[allow(deprecated)]
    Ok(ExpandedSigningKey::<MlDsa65>::from_expanded(&encoded_sk))
}

/// Whether every coefficient of s1 and s2 in an ML-DSA-65 expanded secret key is in range:
/// each is a 4-bit field (eta = 4) holding eta - c, so at most 2 * eta = 8. They follow
/// rho (32), K (32) and tr (64): L = 5 polynomials of s1, then K = 6 of s2, 128 bytes each.
/// t0's 13-bit fields span their whole range, so any t0 decodes.
fn secret_vectors_in_range(sk_bytes: &[u8]) -> bool {
    const S_START: usize = 32 + 32 + 64;
    const S_LEN: usize = (5 + 6) * 128;
    sk_bytes
        .get(S_START..S_START + S_LEN)
        .is_some_and(|s| s.iter().all(|b| b & 0x0F <= 8 && b >> 4 <= 8))
}

pub(crate) fn sign_with(
    sk: &ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa65>,
    message: &[u8],
) -> Vec<u8> {
    use ml_dsa::signature::Signer;
    let sig: ml_dsa::Signature<ml_dsa::MlDsa65> = sk.sign(message);
    sig.encode().as_slice().to_vec()
}

pub(crate) fn decode_verifying_key(
    public_key: &[u8],
) -> Result<ml_dsa::VerifyingKey<ml_dsa::MlDsa65>, Error> {
    use ml_dsa::{EncodedVerifyingKey, MlDsa65, VerifyingKey};
    let encoded_pk = EncodedVerifyingKey::<MlDsa65>::try_from(public_key).map_err(|_| {
        citadel_io::error!(
            citadel_io::ErrorCode::SigKeyDeserializeFailed,
            "ML-DSA",
            "public key"
        )
    })?;
    Ok(VerifyingKey::<MlDsa65>::decode(&encoded_pk))
}

pub(crate) fn verify_with(
    pk: &ml_dsa::VerifyingKey<ml_dsa::MlDsa65>,
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    use ml_dsa::signature::Verifier;
    use ml_dsa::{EncodedSignature, MlDsa65, Signature};
    let encoded_sig = EncodedSignature::<MlDsa65>::try_from(signature).map_err(|_| {
        citadel_io::error!(
            citadel_io::ErrorCode::SigKeyDeserializeFailed,
            "ML-DSA",
            "signature"
        )
    })?;
    let sig = Signature::decode(&encoded_sig).ok_or_else(|| {
        citadel_io::error!(
            citadel_io::ErrorCode::SigDecodeFailed,
            "ML-DSA",
            "signature"
        )
    })?;
    pk.verify(message, &sig)
        .map_err(|_| citadel_io::error!(citadel_io::ErrorCode::SigVerificationFailed, "ML-DSA"))
}
