//! ChaCha20-Poly1305 (RFC 8439), composed here over the `chacha20` and `poly1305` crates so the
//! keystream is always drawn in whole batches of the backend's parallel width.
//!
//! chacha20 0.10's SIMD backends compute a full batch (8 blocks on NEON, 4 on SSE2/AVX2) for every
//! keystream block they are asked for, and the `cipher` wrapper asks for blocks one at a time below
//! a batch: the Poly1305 key (block 0), the whole blocks short of a batch, and the final partial
//! block each cost a batch. chacha20poly1305 0.11 hits all three on every packet; a 256 B seal on
//! NEON computed 40 blocks to use 5. Drawing whole batches computes each block once. Where the
//! backend computes one block per call (wasm, and any target without a SIMD backend) nothing is
//! wasted, and chacha20poly1305 seals as before. The bytes are RFC 8439's, unchanged.
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20poly1305::aead::AeadInOut;
use poly1305::universal_hash::{KeyInit, UniversalHash};
use poly1305::Poly1305;
use zeroize::{Zeroize, ZeroizeOnDrop};

const BLOCK: usize = 64;

/// The blocks chacha20 0.10 computes per backend call on this target (its `ParBlocksSize`).
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
const PAR_BLOCKS: usize = 8;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const PAR_BLOCKS: usize = 4;
#[cfg(not(any(
    all(target_arch = "aarch64", target_feature = "neon"),
    target_arch = "x86",
    target_arch = "x86_64"
)))]
const PAR_BLOCKS: usize = 1;

const BATCH: usize = PAR_BLOCKS * BLOCK;

/// The 32-bit block counter covers block 0, the message, and up to a batch drawn past its end.
/// A message that would run the counter out is refused instead of panicking in `chacha20`; the
/// limit sits about 256 GiB in, far past any packet.
const MAX_MESSAGE_BLOCKS: usize = u32::MAX as usize - 2 * PAR_BLOCKS;

/// Poly1305's one-time key: the first bytes of keystream block 0.
const MAC_KEY_LEN: usize = size_of::<poly1305::Key>();

/// A ChaCha20-Poly1305 key. Wiped when it drops.
#[derive(Clone)]
pub struct ChaCha20Poly1305Batched {
    key: chacha20::Key,
}

impl Drop for ChaCha20Poly1305Batched {
    fn drop(&mut self) {
        self.key.as_mut_slice().zeroize();
    }
}

impl ZeroizeOnDrop for ChaCha20Poly1305Batched {}

/// A message too long for one nonce, or a tag that did not match. Carries nothing about which.
#[derive(Debug)]
pub struct Rejected;

/// One message's keystream: the first batch (Poly1305 key in block 0, then the message's first
/// blocks) is drawn before anything is authenticated, so opening can verify before it decrypts.
struct Keystream {
    cipher: chacha20::ChaCha20,
    first: [u8; BATCH],
}

impl Drop for Keystream {
    fn drop(&mut self) {
        self.first[..].zeroize();
    }
}

impl Keystream {
    fn new(key: &chacha20::Key, nonce: &chacha20::Nonce) -> Self {
        let mut cipher = chacha20::ChaCha20::new(key, nonce);
        let mut first = [0u8; BATCH];
        cipher.apply_keystream(&mut first);
        Self { cipher, first }
    }

    /// Poly1305 keyed with the first 32 bytes of block 0, read in place.
    fn mac(&self) -> Result<Poly1305, Rejected> {
        let mac_key = self.first.get(..MAC_KEY_LEN).ok_or(Rejected)?;
        let mac_key = <&poly1305::Key>::try_from(mac_key).map_err(|_| Rejected)?;
        Ok(Poly1305::new(mac_key))
    }

    /// XORs the keystream from block 1 onwards into `buf`, never asking for less than a batch.
    fn apply(mut self, buf: &mut [u8]) {
        // The first batch's message blocks cover the head (the XOR stops at the shorter).
        xor(buf, &self.first[BLOCK..]);
        let Some(rest) = buf.get_mut(BATCH - BLOCK..) else {
            return;
        };
        let whole = rest.len() - rest.len() % BATCH;
        let (batches, tail) = rest.split_at_mut(whole);
        self.cipher.apply_keystream(batches);
        if !tail.is_empty() {
            let mut last = [0u8; BATCH];
            self.cipher.apply_keystream(&mut last);
            xor(tail, &last);
            last[..].zeroize();
        }
    }
}

fn xor(dst: &mut [u8], keystream: &[u8]) {
    for (d, k) in dst.iter_mut().zip(keystream) {
        *d ^= k;
    }
}

/// Absorbs RFC 8439's MAC input: `ad`, the ciphertext, each zero-padded to 16, then both lengths.
fn absorb(mut mac: Poly1305, ad: &[u8], ciphertext: &[u8]) -> Poly1305 {
    mac.update_padded(ad);
    mac.update_padded(ciphertext);
    let mut lengths = poly1305::Block::default();
    lengths[..8].copy_from_slice(&(ad.len() as u64).to_le_bytes());
    lengths[8..].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    mac.update(&[lengths]);
    mac
}

/// Where chacha20 computes one block per call (its portable backend: wasm and the rest), nothing
/// is wasted and chacha20poly1305 itself is the cheaper composition: batching buys nothing there.
fn single_block(key: &chacha20::Key) -> chacha20poly1305::ChaCha20Poly1305 {
    use chacha20poly1305::KeyInit;
    chacha20poly1305::ChaCha20Poly1305::new(key)
}

fn within_counter(len: usize) -> Result<(), Rejected> {
    if len / BLOCK >= MAX_MESSAGE_BLOCKS {
        Err(Rejected)
    } else {
        Ok(())
    }
}

impl ChaCha20Poly1305Batched {
    pub fn new(key: &chacha20::Key) -> Self {
        Self { key: *key }
    }

    /// Encrypts `buf` in place and returns the tag over `ad` and the ciphertext.
    pub fn seal(
        &self,
        nonce: &chacha20::Nonce,
        ad: &[u8],
        buf: &mut [u8],
    ) -> Result<poly1305::Tag, Rejected> {
        if PAR_BLOCKS == 1 {
            return single_block(&self.key)
                .encrypt_inout_detached(nonce, ad, buf.into())
                .map_err(|_| Rejected);
        }
        within_counter(buf.len())?;
        let keystream = Keystream::new(&self.key, nonce);
        let mac = keystream.mac()?;
        keystream.apply(buf);
        Ok(absorb(mac, ad, buf).finalize())
    }

    /// Verifies `tag` over `ad` and the ciphertext in constant time, and only then decrypts `buf`
    /// in place. On `Err`, `buf` is untouched.
    pub fn open(
        &self,
        nonce: &chacha20::Nonce,
        ad: &[u8],
        buf: &mut [u8],
        tag: &poly1305::Tag,
    ) -> Result<(), Rejected> {
        if PAR_BLOCKS == 1 {
            return single_block(&self.key)
                .decrypt_inout_detached(nonce, ad, buf.into(), tag)
                .map_err(|_| Rejected);
        }
        within_counter(buf.len())?;
        let keystream = Keystream::new(&self.key, nonce);
        absorb(keystream.mac()?, ad, buf)
            .verify(tag)
            .map_err(|_| Rejected)?;
        keystream.apply(buf);
        Ok(())
    }
}
