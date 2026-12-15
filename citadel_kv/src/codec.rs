//! The on-disk format, as pure functions over bytes.
//!
//! Slot header (64 bytes): `magic(8) | format u32 | flags u32 | generation u64 | base_seq u64 |
//! snapshot_end u64 | pad(8) | blake3-128 of bytes 0..48`.
//!
//! Frame: `body_len u32 | seq u64 | body | blake3-128(body_len ‖ seq ‖ body)`; body =
//! `op_count u32` then per op `tag u8 | key_len u32 | key | [val_len u32 | val]`.
//! Integers are little-endian.

use crate::{Error, Op};
use alloc::vec::Vec;

/// Identifies a slot file of this store.
pub const MAGIC: [u8; 8] = *b"CITDLKV\0";
/// The format this crate writes and reads.
pub const FORMAT: u32 = 1;
/// Bytes of the slot header; frames start here.
pub const HEADER_LEN: u64 = 64;
/// Bytes of a checksum.
pub const SUM_LEN: usize = 16;
/// Bytes before a frame's body: its length and sequence number.
pub const FRAME_PREFIX: usize = 12;
/// Bytes a frame adds around its ops: prefix, op count and checksum.
pub const FRAME_OVERHEAD: usize = FRAME_PREFIX + 4 + SUM_LEN;

const TAG_PUT: u8 = 1;
const TAG_DELETE: u8 = 2;
const TAG_DELETE_PREFIX: u8 = 3;

/// A slot's header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Higher wins between the two slots.
    pub generation: u64,
    /// The sequence number of the slot's first frame.
    pub base_seq: u64,
    /// Where the compacted snapshot ends; every frame before it must verify.
    pub snapshot_end: u64,
}

fn checksum(parts: &[&[u8]]) -> [u8; SUM_LEN] {
    digest_parts(parts)
}

/// The store's checksum (BLAKE3, first 128 bits) of `bytes`: also what callers use to tell whether
/// a record they hold matches the one stored.
pub fn digest(bytes: &[u8]) -> [u8; SUM_LEN] {
    digest_parts(&[bytes])
}

fn digest_parts(parts: &[&[u8]]) -> [u8; SUM_LEN] {
    let mut hasher = blake3::Hasher::new();
    for part in parts {
        let _ = hasher.update(part);
    }
    let mut out = [0u8; SUM_LEN];
    out.copy_from_slice(&hasher.finalize().as_bytes()[..SUM_LEN]);
    out
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let raw = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(raw.try_into().ok()?))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    let raw = bytes.get(at..at.checked_add(8)?)?;
    Some(u64::from_le_bytes(raw.try_into().ok()?))
}

impl Header {
    /// The header's bytes.
    pub fn encode(&self) -> [u8; HEADER_LEN as usize] {
        let mut out = [0u8; HEADER_LEN as usize];
        out[0..8].copy_from_slice(&MAGIC);
        out[8..12].copy_from_slice(&FORMAT.to_le_bytes());
        out[16..24].copy_from_slice(&self.generation.to_le_bytes());
        out[24..32].copy_from_slice(&self.base_seq.to_le_bytes());
        out[32..40].copy_from_slice(&self.snapshot_end.to_le_bytes());
        let sum = checksum(&[&out[..48]]);
        out[48..64].copy_from_slice(&sum);
        out
    }

    /// The header at the start of `bytes`, if one is there and verifies.
    pub fn decode(bytes: &[u8]) -> Option<Header> {
        let raw = bytes.get(..HEADER_LEN as usize)?;
        let valid = raw[..8] == MAGIC
            && u32_at(raw, 8)? == FORMAT
            && u32_at(raw, 12)? == 0
            && raw[48..64] == checksum(&[&raw[..48]]);
        valid.then_some(Header {
            generation: u64_at(raw, 16)?,
            base_seq: u64_at(raw, 24)?,
            snapshot_end: u64_at(raw, 32)?,
        })
    }
}

fn len32(len: usize) -> Result<[u8; 4], Error> {
    u32::try_from(len)
        .map(u32::to_le_bytes)
        .map_err(|_| Error::TooLarge)
}

/// The bytes an op takes inside a frame body.
pub fn op_len(op: &Op) -> usize {
    match op {
        Op::Put { key, value } => 9 + key.len() + value.len(),
        Op::Delete { key: bytes } | Op::DeletePrefix { prefix: bytes } => 5 + bytes.len(),
    }
}

/// The frame holding `ops`, numbered `seq`.
pub fn encode_frame(seq: u64, ops: &[Op]) -> Result<Vec<u8>, Error> {
    let body_len = 4 + ops.iter().map(op_len).sum::<usize>();
    let mut out = Vec::with_capacity(FRAME_PREFIX + body_len + SUM_LEN);
    out.extend_from_slice(&len32(body_len)?);
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&len32(ops.len())?);
    for op in ops {
        let (tag, key, value) = match op {
            Op::Put { key, value } => (TAG_PUT, key, Some(value)),
            Op::Delete { key } => (TAG_DELETE, key, None),
            Op::DeletePrefix { prefix } => (TAG_DELETE_PREFIX, prefix, None),
        };
        out.push(tag);
        out.extend_from_slice(&len32(key.len())?);
        out.extend_from_slice(key);
        if let Some(value) = value {
            out.extend_from_slice(&len32(value.len())?);
            out.extend_from_slice(value);
        }
    }
    let sum = checksum(&[&out]);
    out.extend_from_slice(&sum);
    Ok(out)
}

#[path = "codec_frame.rs"]
mod frame;
pub use frame::{parse_frame, Frame, OpRef};
