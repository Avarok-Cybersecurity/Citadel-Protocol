//! The batched ChaCha20-Poly1305 against chacha20poly1305 0.11, byte for byte, at every length
//! across several batches, so every head/whole-batch/tail split is covered on every backend.
use crate::chacha_batched::ChaCha20Poly1305Batched;
use chacha20poly1305::aead::{AeadInOut, KeyInit};

const KEY: [u8; 32] = [0x42; 32];
const NONCE: [u8; 12] = [0x24; 12];
/// Past three 8-block batches, the widest backend's.
const MAX_LEN: usize = 3 * 8 * 64 + 130;

fn plaintext(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(29) ^ 0xA5)
        .collect()
}

#[test]
fn every_length_seals_to_the_reference_bytes_and_opens_again() {
    let reference = chacha20poly1305::ChaCha20Poly1305::new(&KEY.into());
    let batched = ChaCha20Poly1305Batched::new(&KEY.into());
    for len in 0..=MAX_LEN {
        let ad = plaintext(len % 41);
        let pt = plaintext(len);
        let mut expected = pt.clone();
        let expected_tag = reference
            .encrypt_inout_detached(&NONCE.into(), &ad, expected.as_mut_slice().into())
            .unwrap();
        let mut got = pt.clone();
        let tag = batched.seal(&NONCE.into(), &ad, &mut got).unwrap();
        assert_eq!(got, expected, "ciphertext differs at {len} B");
        assert_eq!(tag, expected_tag, "tag differs at {len} B");
        batched.open(&NONCE.into(), &ad, &mut got, &tag).unwrap();
        assert_eq!(got, pt, "round trip at {len} B");
    }
}

#[test]
fn a_forgery_is_refused_and_leaves_the_ciphertext_untouched() {
    let batched = ChaCha20Poly1305Batched::new(&KEY.into());
    for len in [0usize, 1, 63, 64, 448, 449, 1150] {
        let ad = b"header".to_vec();
        let mut sealed = plaintext(len);
        let tag = batched.seal(&NONCE.into(), &ad, &mut sealed).unwrap();

        let mut bad_tag = tag;
        bad_tag[0] ^= 1;
        let mut buf = sealed.clone();
        assert!(batched
            .open(&NONCE.into(), &ad, &mut buf, &bad_tag)
            .is_err());
        assert_eq!(buf, sealed, "a refused open must not decrypt ({len} B)");

        assert!(batched
            .open(&NONCE.into(), b"headeR", &mut buf, &tag)
            .is_err());
        if len > 0 {
            buf[len - 1] ^= 0x80;
            assert!(batched.open(&NONCE.into(), &ad, &mut buf, &tag).is_err());
        }
    }
}
