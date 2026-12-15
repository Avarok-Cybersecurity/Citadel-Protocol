//! An account's whole-account bincode, made from its stored records: what a whole-account file
//! held, so the same stored account always gives the same bytes (a handover compares their
//! digests). The order of the parts is the account type's own (`Records::layout`); the values are
//! the stored ones, the keyed map's entries in key order.

use super::keys::RecordKey;
use super::records_de::RecordSet;
use super::records_ser::{Part, SEGMENT_STR, SEGMENT_U64};

/// The bincode of the account `stored` holds, its parts in `layout`'s order.
pub(crate) fn assemble(layout: &[Part], stored: &RecordSet) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut maps: Vec<&RecordKey> = Vec::new();
    for part in layout {
        let path = match part {
            Part::Leaf(path) | Part::Map(path) => path,
        };
        if maps
            .iter()
            .any(|map| path.as_bytes().starts_with(map.as_bytes()))
        {
            continue;
        }
        match part {
            Part::Leaf(path) => {
                let value = stored
                    .get(path)
                    .ok_or_else(|| format!("record {:?} is not stored", path.as_bytes()))?;
                out.extend_from_slice(value);
            }
            Part::Map(path) => {
                map(stored, path, &mut out)?;
                maps.push(path);
            }
        }
    }
    Ok(out)
}

fn map(stored: &RecordSet, path: &RecordKey, out: &mut Vec<u8>) -> Result<(), String> {
    let children = stored.children(path);
    out.extend_from_slice(&(children.len() as u64).to_le_bytes());
    for (segment, child) in children {
        match segment.split_first() {
            Some((&SEGMENT_U64, key)) if key.len() == 8 => {
                let key: [u8; 8] = key
                    .try_into()
                    .map_err(|_| "a u64 key is 8 bytes".to_string())?;
                out.extend_from_slice(&u64::from_be_bytes(key).to_le_bytes());
            }
            Some((&SEGMENT_STR, key)) => {
                out.extend_from_slice(&(key.len() as u64).to_le_bytes());
                out.extend_from_slice(key);
            }
            _ => {
                return Err(format!(
                    "a stored key under {:?} has no known type",
                    path.as_bytes()
                ))
            }
        }
        match stored.get(&child) {
            Some(value) => out.extend_from_slice(value),
            None => map(stored, &child, out)?,
        }
    }
    Ok(())
}
