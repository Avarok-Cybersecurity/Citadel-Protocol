//! The keydir: where each live record's value sits in the active slot.

use crate::codec::OpRef;
use crate::Purge;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// Where a value sits and what its record costs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Entry {
    /// Offset of the value in the slot.
    pub offset: u64,
    /// The value's length.
    pub len: usize,
    /// The bytes of its put op, counted as live.
    pub size: u64,
}

/// Every live key, in byte order, with the live bytes they account for.
#[derive(Debug, Default)]
pub(crate) struct Index {
    map: BTreeMap<Vec<u8>, Entry>,
    live: u64,
}

impl Index {
    /// Applies the ops of a frame that starts at `frame_at` in the slot. Returns whether they
    /// deleted or replaced a record `purge` covers: its old bytes are now dead in the slot.
    pub fn apply(&mut self, frame_at: u64, ops: &[OpRef<'_>], purge: Purge) -> bool {
        let mut killed = false;
        for op in ops {
            match *op {
                OpRef::Put {
                    key,
                    value_at,
                    value,
                } => {
                    let entry = Entry {
                        offset: frame_at + value_at as u64,
                        len: value.len(),
                        size: (9 + key.len() + value.len()) as u64,
                    };
                    self.live += entry.size;
                    if let Some(old) = self.map.insert(key.to_vec(), entry) {
                        self.live -= old.size;
                        killed |= purge.covers(key);
                    }
                }
                OpRef::Delete { key } => killed |= self.remove(key) && purge.covers(key),
                OpRef::DeletePrefix { prefix } => {
                    let doomed: Vec<Vec<u8>> = self
                        .map
                        .range(prefix.to_vec()..)
                        .take_while(|(key, _)| key.starts_with(prefix))
                        .map(|(key, _)| key.clone())
                        .collect();
                    for key in doomed {
                        killed |= self.remove(&key) && purge.covers(&key);
                    }
                }
            }
        }
        killed
    }

    /// Removes `key`; whether it was there.
    fn remove(&mut self, key: &[u8]) -> bool {
        let old = self.map.remove(key);
        if let Some(old) = &old {
            self.live -= old.size;
        }
        old.is_some()
    }

    pub fn get(&self, key: &[u8]) -> Option<&Entry> {
        self.map.get(key)
    }

    /// Keys starting with `prefix`, in byte order.
    pub fn with_prefix<'a>(
        &'a self,
        prefix: &'a [u8],
    ) -> impl Iterator<Item = (&'a [u8], &'a Entry)> + 'a {
        self.map
            .range(prefix.to_vec()..)
            .take_while(move |(key, _)| key.starts_with(prefix))
            .map(|(key, entry)| (key.as_slice(), entry))
    }

    pub fn live_bytes(&self) -> u64 {
        self.live
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }
}
