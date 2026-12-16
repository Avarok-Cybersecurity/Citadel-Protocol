//! The receive side of the anti-replay window: which PIDs within [`HISTORY_LEN`] below the
//! highest accepted have been seen, one bit each.
//!
//! The bit for PID `p` is bit `p % HISTORY_LEN`. When the highest PID advances, the bits of the
//! PIDs it skips over are cleared: they belonged to PIDs that have just fallen below the floor.

use crate::replay_attack_container::HISTORY_LEN;

const WORD_BITS: u64 = u64::BITS as u64;
const WORDS: usize = (HISTORY_LEN / WORD_BITS) as usize;
const _: () = assert!(HISTORY_LEN.is_multiple_of(WORD_BITS) && HISTORY_LEN > 0);

/// What [`ReplayWindow::accept`] made of a PID.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Not seen before, and within the window: now recorded.
    Fresh,
    /// Seen before, within the window.
    Duplicate,
    /// More than [`HISTORY_LEN`] below the highest PID accepted; `floor` is the lowest accepted.
    BelowFloor { floor: u64 },
}

pub(crate) struct ReplayWindow {
    /// One past the highest PID accepted.
    high_water: u64,
    seen: Box<[u64; WORDS]>,
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self {
            high_water: 0,
            seen: Box::new([0; WORDS]),
        }
    }
}

impl ReplayWindow {
    pub(crate) fn high_water(&self) -> u64 {
        self.high_water
    }

    fn floor(&self) -> u64 {
        self.high_water.saturating_sub(HISTORY_LEN)
    }

    fn slot(pid: u64) -> (usize, u64) {
        let index = pid % HISTORY_LEN;
        ((index / WORD_BITS) as usize, 1 << (index % WORD_BITS))
    }

    pub(crate) fn accept(&mut self, pid: u64) -> Verdict {
        let floor = self.floor();
        if pid < floor {
            return Verdict::BelowFloor { floor };
        }
        if pid >= self.high_water {
            let next = pid.saturating_add(1);
            self.clear(self.high_water, next);
            self.high_water = next;
        }
        let (word, bit) = Self::slot(pid);
        if self.seen[word] & bit != 0 {
            return Verdict::Duplicate;
        }
        self.seen[word] |= bit;
        Verdict::Fresh
    }

    /// Clears the bits of PIDs `from..to`.
    fn clear(&mut self, from: u64, to: u64) {
        if to.saturating_sub(from) >= HISTORY_LEN {
            self.seen.fill(0);
            return;
        }
        let mut pid = from;
        while pid < to {
            let index = pid % HISTORY_LEN;
            let offset = index % WORD_BITS;
            let span = (WORD_BITS - offset).min(to - pid);
            let mask = if span == WORD_BITS {
                u64::MAX
            } else {
                ((1u64 << span) - 1) << offset
            };
            self.seen[(index / WORD_BITS) as usize] &= !mask;
            pid += span;
        }
    }

    /// The PIDs seen within the window, lowest first.
    pub(crate) fn seen(&self) -> impl Iterator<Item = u64> + '_ {
        (self.floor()..self.high_water).filter(|&pid| {
            let (word, bit) = Self::slot(pid);
            self.seen[word] & bit != 0
        })
    }

    /// The window as stored: `high_water`, and the PIDs `seen` below it. Those below the window's
    /// floor, or at or above `high_water`, are ignored.
    pub(crate) fn restore(high_water: u64, seen: impl IntoIterator<Item = u64>) -> Self {
        let mut window = Self {
            high_water,
            ..Self::default()
        };
        let floor = window.floor();
        for pid in seen
            .into_iter()
            .filter(|pid| (floor..high_water).contains(pid))
        {
            let (word, bit) = Self::slot(pid);
            window.seen[word] |= bit;
        }
        window
    }
}
