//! Recovery as a pure scan of a slot's bytes: which frames count, and where the slot really ends.

use crate::codec::{parse_frame, Frame, Header, HEADER_LEN};
use crate::Error;
use alloc::vec::Vec;

/// What a slot's scan found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scan<'a> {
    /// The slot's header.
    pub header: Header,
    /// Every frame that counts, with its offset.
    pub frames: Vec<(u64, Frame<'a>)>,
    /// The end of the last frame that counts.
    pub valid_end: u64,
    /// The sequence number the next frame takes.
    pub next_seq: u64,
    /// Where a torn tail starts, if the slot has one.
    pub torn_at: Option<u64>,
}

/// Scans the slot `slot` whose bytes are `image`. `Ok(None)`: not a usable slot (no valid header,
/// or a snapshot that does not verify to its end: a compaction cut short).
/// `Err(Corrupt)`: a damaged frame with a valid one after it.
pub fn scan(slot: usize, image: &[u8]) -> Result<Option<Scan<'_>>, Error> {
    let Some(header) = Header::decode(image) else {
        return Ok(None);
    };
    let snapshot_end = match usize::try_from(header.snapshot_end) {
        Ok(end) if end >= HEADER_LEN as usize && end <= image.len() => end,
        _ => return Ok(None),
    };
    let (mut pos, mut seq, mut frames) = (HEADER_LEN as usize, header.base_seq, Vec::new());
    while pos < snapshot_end {
        let Some(frame) = parse_frame(image, pos, seq) else {
            return Ok(None);
        };
        let next = pos + frame.len;
        frames.push((pos as u64, frame));
        (pos, seq) = (next, seq + 1);
    }
    if pos != snapshot_end {
        return Ok(None);
    }
    let mut torn_at = None;
    while pos < image.len() {
        if let Some(frame) = parse_frame(image, pos, seq) {
            let next = pos + frame.len;
            frames.push((pos as u64, frame));
            (pos, seq) = (next, seq + 1);
            continue;
        }
        if verifies_after(image, pos, seq) {
            return Err(Error::Corrupt {
                slot,
                offset: pos as u64,
            });
        }
        torn_at = Some(pos as u64);
        break;
    }
    Ok(Some(Scan {
        header,
        frames,
        valid_end: pos as u64,
        next_seq: seq,
        torn_at,
    }))
}

/// Whether, past the bad frame at `pos`, the frame its length field points to verifies as the
/// next one: then the bad frame is damage in the middle of the log, not its torn end.
fn verifies_after(image: &[u8], pos: usize, seq: u64) -> bool {
    let Some(raw) = image.get(pos..pos + 4) else {
        return false;
    };
    let body_len = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    let declared_end = pos
        .checked_add(crate::codec::FRAME_PREFIX + crate::codec::SUM_LEN)
        .and_then(|end| end.checked_add(body_len));
    match declared_end {
        Some(next) if next < image.len() => parse_frame(image, next, seq + 1).is_some(),
        _ => false,
    }
}
