//! Reading a frame back: the verification that recovery and the index rely on.

use super::{
    checksum, u32_at, u64_at, FRAME_PREFIX, SUM_LEN, TAG_DELETE, TAG_DELETE_PREFIX, TAG_PUT,
};
use alloc::vec::Vec;

/// An op of a verified frame, borrowing from the slot image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpRef<'a> {
    /// A put; `value_at` is the value's offset from the frame's start.
    Put {
        /// The record's key.
        key: &'a [u8],
        /// Offset of the value from the start of the frame.
        value_at: usize,
        /// The value.
        value: &'a [u8],
    },
    /// A delete.
    Delete {
        /// The record's key.
        key: &'a [u8],
    },
    /// A delete of every key with this prefix.
    DeletePrefix {
        /// The prefix.
        prefix: &'a [u8],
    },
}

/// A frame that verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame<'a> {
    /// The frame's total length in bytes.
    pub len: usize,
    /// Its ops, in order.
    pub ops: Vec<OpRef<'a>>,
}

/// The frame at `at` in `image`, if one is there, numbered `seq`, whose checksum verifies and
/// whose body is well formed. `None` for anything else: a torn, stale or damaged frame.
pub fn parse_frame(image: &[u8], at: usize, seq: u64) -> Option<Frame<'_>> {
    let body_len = u32_at(image, at)? as usize;
    let body_at = at.checked_add(FRAME_PREFIX)?;
    let sum_at = body_at.checked_add(body_len)?;
    let end = sum_at.checked_add(SUM_LEN)?;
    if u64_at(image, at + 4)? != seq || image.len() < end {
        return None;
    }
    if image[sum_at..end] != checksum(&[&image[at..sum_at]]) {
        return None;
    }
    let ops = parse_ops(image, body_at, sum_at, at)?;
    Some(Frame { len: end - at, ops })
}

fn parse_ops(image: &[u8], mut pos: usize, end: usize, frame_at: usize) -> Option<Vec<OpRef<'_>>> {
    let body = &image[..end];
    let count = u32_at(body, pos)?;
    pos += 4;
    let mut ops = Vec::new();
    for _ in 0..count {
        let tag = *body.get(pos)?;
        let key_len = u32_at(body, pos + 1)? as usize;
        let key_at = pos + 5;
        let key = body.get(key_at..key_at.checked_add(key_len)?)?;
        pos = key_at + key_len;
        ops.push(match tag {
            TAG_PUT => {
                let value_len = u32_at(body, pos)? as usize;
                let value_at = pos + 4;
                let value = body.get(value_at..value_at.checked_add(value_len)?)?;
                pos = value_at + value_len;
                OpRef::Put {
                    key,
                    value_at: value_at - frame_at,
                    value,
                }
            }
            TAG_DELETE => OpRef::Delete { key },
            TAG_DELETE_PREFIX => OpRef::DeletePrefix { prefix: key },
            _ => return None,
        });
    }
    (pos == end).then_some(ops)
}
