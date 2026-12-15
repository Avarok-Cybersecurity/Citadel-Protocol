//! Known answers for the symmetric AEAD modules, pinned to the bytes the RustCrypto 0.10 crates
//! (aes-gcm 0.10.3, chacha20poly1305 0.10.1, ascon-aead 0.4) produced. Any backend change (a crate
//! upgrade, a different library) must reproduce them exactly: a peer on the old build decrypts
//! what this one seals only if the bytes are the same.
use crate::encryption::AeadModule;
use crate::export::keys_to_aead_store;
use crate::{PQNode, PostQuantumMetaKex};
use citadel_types::crypto::{CryptoParameters, EncryptionAlgorithm, KemAlgorithm, SigAlgorithm};
use generic_array::GenericArray;
use sha3::{Digest, Sha3_256};
use std::sync::Arc;

const LENGTHS: [usize; 9] = [0, 1, 15, 16, 17, 64, 256, 1150, 4097];
const AADS: [&[u8]; 2] = [b"", b"citadel aad / header bytes"];

fn modules(alg: EncryptionAlgorithm) -> Box<dyn AeadModule> {
    let alice = GenericArray::clone_from_slice(&[0x11u8; 32]);
    let bob = GenericArray::clone_from_slice(&[0x22u8; 32]);
    let kex = PostQuantumMetaKex {
        remote_public_key: None,
        public_key: Arc::new(Vec::new().into()),
        secret_key: None,
        ciphertext: None,
        shared_secret: None,
        kem_alg: KemAlgorithm::MlKem768Fips203,
    };
    let params = CryptoParameters {
        encryption_algorithm: alg,
        kem_algorithm: KemAlgorithm::MlKem768Fips203,
        sig_algorithm: SigAlgorithm::None,
    };
    let (local, _) = keys_to_aead_store(&alice, &bob, &kex, params, None, PQNode::Alice).unwrap();
    local.unwrap()
}

fn nonce() -> [u8; 32] {
    let mut n = [0u8; 32];
    for (i, b) in n.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(7).wrapping_add(3);
    }
    n
}

fn plaintext(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31) ^ 0x5A)
        .collect()
}

/// Seals every length and AAD, checks each opens again, and digests every ciphertext in order.
fn transcript_digest(alg: EncryptionAlgorithm) -> String {
    let module = modules(alg);
    let nonce = nonce();
    let mut digest = Sha3_256::default();
    for len in LENGTHS {
        for aad in AADS {
            let pt = plaintext(len);
            let mut buf = pt.clone();
            module.encrypt_in_place(&nonce, aad, &mut buf).unwrap();
            assert_eq!(buf.len(), len + 16, "{alg:?}: the tag is 16 bytes");
            digest.update((len as u64).to_be_bytes());
            digest.update(&buf);
            module.decrypt_in_place(&nonce, aad, &mut buf).unwrap();
            assert_eq!(buf, pt, "{alg:?} len {len}: round trip");
        }
    }
    hex(&digest.finalize())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn short_vector(alg: EncryptionAlgorithm) -> String {
    let mut buf = plaintext(17);
    modules(alg)
        .encrypt_in_place(&nonce(), AADS[1], &mut buf)
        .unwrap();
    hex(&buf)
}

#[test]
fn aes_gcm_256_matches_the_0_10_bytes() {
    let alg = EncryptionAlgorithm::AES_GCM_256;
    assert_eq!(short_vector(alg), AES_SHORT);
    assert_eq!(transcript_digest(alg), AES_DIGEST);
}

#[test]
fn chacha20_poly1305_matches_the_0_10_bytes() {
    let alg = EncryptionAlgorithm::ChaCha20Poly_1305;
    assert_eq!(short_vector(alg), CHACHA_SHORT);
    assert_eq!(transcript_digest(alg), CHACHA_DIGEST);
}

#[test]
fn ascon80pq_matches_the_0_4_bytes() {
    let alg = EncryptionAlgorithm::Ascon80pq;
    assert_eq!(short_vector(alg), ASCON_SHORT);
    assert_eq!(transcript_digest(alg), ASCON_DIGEST);
}

/// A flipped ciphertext bit, a flipped tag bit and a different AAD are each refused.
#[test]
fn every_module_refuses_tampering() {
    for alg in [
        EncryptionAlgorithm::AES_GCM_256,
        EncryptionAlgorithm::ChaCha20Poly_1305,
        EncryptionAlgorithm::Ascon80pq,
    ] {
        let module = modules(alg);
        let mut sealed = plaintext(64);
        module
            .encrypt_in_place(&nonce(), AADS[1], &mut sealed)
            .unwrap();
        for idx in [0usize, 63, 64, 79] {
            let mut bad = sealed.clone();
            bad[idx] ^= 1;
            assert!(module
                .decrypt_in_place(&nonce(), AADS[1], &mut bad)
                .is_err());
        }
        let mut other_aad = sealed.clone();
        assert!(module
            .decrypt_in_place(&nonce(), AADS[0], &mut other_aad)
            .is_err());
        let mut short = sealed[..15].to_vec();
        assert!(module
            .decrypt_in_place(&nonce(), AADS[1], &mut short)
            .is_err());
    }
}

const AES_SHORT: &str = "940a291949e7efda53cde6fac19e22c41f7fb461d9031b8648e355dab947d70db7";
const AES_DIGEST: &str = "53ca59329548dc53fbf17e389ed829791ac669c4778a7ba8b50496ca9fd3987c";
const CHACHA_SHORT: &str = "6dedb4a938749dce0508a85abb4017db0628f5ec6ec139825b4f473e219750f2b0";
const CHACHA_DIGEST: &str = "caee163fd6ad8a2edc13093e9f76cc536f56fcc2da951635f3634592d4494c14";
const ASCON_SHORT: &str = "7abf1e04b4b25c8b5971aef7a664bb8b68135b559ffc03afb621b6552f54e715b0";
const ASCON_DIGEST: &str = "2c7a4baf36f4339c20c059463a35fea13f8b1c59130388ef13dd24840fef8429";
