//! When to compact, as pure arithmetic over the store's figures.

use crate::Error;

/// When the store compacts, and how it writes the compacted snapshot. Every field is required:
/// the store has no thresholds of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactionPolicy {
    /// No compaction while the slot's data is smaller than this.
    pub min_bytes: u64,
    /// Compact once `waste / data ≥ waste_num / waste_den`.
    pub waste_num: u64,
    /// See `waste_num`. Must be positive and at least `waste_num`.
    pub waste_den: u64,
    /// The snapshot is written in frames of about this many bytes of records.
    pub snapshot_frame_bytes: u64,
}

impl CompactionPolicy {
    /// Refuses a policy that cannot work.
    pub fn validate(&self) -> Result<(), Error> {
        if self.waste_den == 0 {
            return Err(Error::InvalidPolicy("waste_den must be positive"));
        }
        if self.waste_num == 0 || self.waste_num > self.waste_den {
            return Err(Error::InvalidPolicy("waste_num must be in 1..=waste_den"));
        }
        if self.snapshot_frame_bytes == 0 {
            return Err(Error::InvalidPolicy(
                "snapshot_frame_bytes must be positive",
            ));
        }
        Ok(())
    }

    /// Whether a slot holding `data_len` bytes of frames, `live_bytes` of them live, is due.
    pub fn due(&self, data_len: u64, live_bytes: u64) -> bool {
        let waste = u128::from(data_len.saturating_sub(live_bytes));
        data_len >= self.min_bytes
            && waste * u128::from(self.waste_den)
                >= u128::from(data_len) * u128::from(self.waste_num)
    }
}
