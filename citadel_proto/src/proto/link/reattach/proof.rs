//! The reattach proof: the existing AEAD under the existing ratchet, over a transcript that binds
//! the claim and the session's resume token. No new primitive (post-quantum only, §5.2).

use super::ReattachBinding;
use crate::proto::session_resume::ResumeToken;
use citadel_crypt::ratchets::Ratchet;
use citadel_io::NetworkError;

/// Separates this transcript from every other use of the session's keys.
const DOMAIN: &[u8] = b"citadel/link/reattach/2";

/// The bytes the proof seals: the domain tag, the binding, the session's resume token, and the
/// ratchet version sealed under, so a proof made under one version does not open as another's.
fn transcript(binding: &ReattachBinding, token: &ResumeToken, ratchet_version: u32) -> Vec<u8> {
    let token = token.to_bytes();
    let mut bytes = Vec::with_capacity(DOMAIN.len() + 8 + 8 + token.len() + 4);
    bytes.extend_from_slice(DOMAIN);
    bytes.extend_from_slice(&binding.cid.to_be_bytes());
    bytes.extend_from_slice(&binding.attempt.to_be_bytes());
    bytes.extend_from_slice(&token);
    bytes.extend_from_slice(&ratchet_version.to_be_bytes());
    bytes
}

/// The client seals `binding` and its session's `token` under its live ratchet.
pub(crate) fn seal_proof<R: Ratchet>(
    ratchet: &R,
    binding: &ReattachBinding,
    token: &ResumeToken,
) -> Result<Vec<u8>, NetworkError> {
    ratchet
        .encrypt(transcript(binding, token, ratchet.version()))
        .map_err(|err| NetworkError::msg(format!("reattach proof: {err}")))
}

/// The server opens `proof` under the held session's ratchet: true only when it decrypts and is
/// exactly the transcript of `binding` and the held session's `token` at that ratchet's version.
pub(crate) fn proof_opens<R: Ratchet>(
    ratchet: &R,
    binding: &ReattachBinding,
    token: &ResumeToken,
    proof: &[u8],
) -> bool {
    let Ok(opened) = ratchet.decrypt(proof) else {
        return false;
    };
    let expected = transcript(binding, token, ratchet.version());
    opened.len() == expected.len()
        && opened
            .iter()
            .zip(expected.iter())
            .fold(0u8, |diff, (a, b)| diff | (a ^ b))
            == 0
}
