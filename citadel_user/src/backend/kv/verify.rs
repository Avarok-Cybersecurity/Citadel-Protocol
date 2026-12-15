//! What a migration checks, entry by entry.
//!
//! Storage: every record reads back byte for byte as written. Mapping: the account rebuilt from
//! the records gives the same records again. Not every field re-encodes as it was read, on any
//! path: a hash map iterates in no fixed order, and decoding a ratchet draws fresh bytes. So a
//! record may also match as a reordering of the same bytes, or, where a second decode of the
//! whole-account file does not reproduce the field either, by its length.

use super::records_de::RecordSet;
use super::records_ser::Records;
use crate::misc::AccountError;
use std::collections::HashMap;

fn by_key(records: &Records) -> HashMap<&[u8], &[u8]> {
    records
        .entries
        .iter()
        .map(|(key, value)| (key.as_bytes(), value.as_slice()))
        .collect()
}

/// Whether `stored` is exactly `expected`, record for record.
pub(super) fn stored_exactly(expected: &Records, stored: &RecordSet) -> Result<(), AccountError> {
    let want = by_key(expected);
    if stored.iter().count() != want.len() {
        return Err(AccountError::msg(format!(
            "{} records written, {} read back",
            want.len(),
            stored.iter().count()
        )));
    }
    for (key, value) in stored.iter() {
        if want.get(key.as_slice()) != Some(&value.as_slice()) {
            return Err(AccountError::msg(format!(
                "record {key:?} did not read back as written"
            )));
        }
    }
    Ok(())
}

/// Whether `again` (the records of the account rebuilt from `expected`) matches `expected`,
/// where `control` is a second decode of the whole-account file, re-encoded.
pub(super) fn equivalent(
    expected: &Records,
    again: &Records,
    control: &Records,
) -> Result<(), AccountError> {
    let (again, control) = (by_key(again), by_key(control));
    if again.len() != expected.entries.len() {
        return Err(AccountError::msg(format!(
            "{} records expected, the rebuilt account has {}",
            expected.entries.len(),
            again.len()
        )));
    }
    for (key, value) in &expected.entries {
        let key = key.as_bytes();
        let Some(rebuilt) = again.get(key) else {
            return Err(AccountError::msg(format!(
                "the rebuilt account has no record {key:?}"
            )));
        };
        let unstable = control.get(key) != Some(&value.as_slice());
        let matches = *rebuilt == value.as_slice()
            || counted(rebuilt) == counted(value)
            || (unstable && rebuilt.len() == value.len());
        if !matches {
            return Err(AccountError::msg(format!(
                "the rebuilt account's record {key:?} differs"
            )));
        }
    }
    Ok(())
}

fn counted(bytes: &[u8]) -> [usize; 256] {
    let mut counts = [0usize; 256];
    bytes.iter().for_each(|byte| counts[*byte as usize] += 1);
    counts
}
