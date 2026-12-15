//! A commit: one frame appended to the slot in force, then a compaction when the frame killed a
//! record the [`Purge`] covers or the waste threshold is reached.

use crate::codec::{encode_frame, parse_frame, HEADER_LEN};
#[cfg(doc)]
use crate::Purge;
use crate::{Batch, BlockIo, Error, Store};

impl<I: BlockIo> Store<I> {
    /// Applies `batch` atomically: one frame, durable before this returns. Then compacts if it
    /// deleted or replaced a record the [`Purge`] covers, or if the waste says so; the frame is
    /// then made durable by the compaction's own barrier (the new slot holds its effect), not by a
    /// flush of its own.
    pub fn commit(&mut self, batch: &Batch) -> Result<(), Error> {
        self.guard()?;
        if batch.is_empty() {
            return Ok(());
        }
        let frame = encode_frame(self.next_seq, batch.ops())?;
        let parsed = parse_frame(&frame, 0, self.next_seq).ok_or(Error::TooLarge)?;
        let (at, active) = (self.end, self.active);
        if let Err(err) = self.slots[active].write_at(at, &frame) {
            self.poisoned = true;
            return Err(err.into());
        }
        let killed = self.index.apply(at, &parsed.ops, self.policy.purge);
        self.end += frame.len() as u64;
        self.next_seq += 1;
        let data_len = self.end - HEADER_LEN;
        if !killed && !self.policy.due(data_len, self.index.live_bytes()) {
            let flushed = self.slots[active].flush();
            self.poisoned |= flushed.is_err();
            return Ok(flushed?);
        }
        let Err(err) = self.compact() else {
            return Ok(());
        };
        // The compaction stopped before its barrier, or after: either way the slot now in force
        // holds the frame, and a flush of it decides whether the commit is durable.
        match self.slots[self.active].flush() {
            Ok(()) => Err(Error::CommittedButCompactionFailed(err.into())),
            Err(_) => Err(err),
        }
    }
}
