//! The store: the pure modules driven over two [`BlockIo`] slots.

use crate::codec::{encode_frame, parse_frame, Header, HEADER_LEN};
use crate::index::Index;
use crate::recovery::{scan, Scan};
use crate::{Batch, BlockIo, CompactionPolicy, Error};
use alloc::vec;
use alloc::vec::Vec;

/// What [`Store::open`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenReport {
    /// The slot in force.
    pub active: usize,
    /// Its generation.
    pub generation: u64,
    /// Where a torn tail was cut off, if there was one.
    pub torn_tail_at: Option<u64>,
    /// Whether the store was empty and has just been initialised.
    pub initialised: bool,
}

/// The store's figures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    /// Bytes of frames in the active slot.
    pub data_len: u64,
    /// Bytes of those that live records account for.
    pub live_bytes: u64,
    /// Live records.
    pub entries: usize,
    /// The active slot's generation.
    pub generation: u64,
}

/// A record store over two slot files. Single-writer: every change takes `&mut self`.
pub struct Store<I: BlockIo> {
    pub(crate) slots: [I; 2],
    pub(crate) active: usize,
    pub(crate) generation: u64,
    pub(crate) end: u64,
    pub(crate) next_seq: u64,
    pub(crate) index: Index,
    pub(crate) policy: CompactionPolicy,
    pub(crate) poisoned: bool,
}

pub(crate) fn read_all<I: BlockIo>(io: &I) -> Result<Vec<u8>, Error> {
    let len = usize::try_from(io.len()?).map_err(|_| Error::TooLarge)?;
    let mut image = vec![0u8; len];
    io.read_at(0, &mut image)?;
    Ok(image)
}

impl<I: BlockIo> Store<I> {
    /// Opens the store held by `slots`: picks the newest slot that verifies, cuts off a torn tail,
    /// rebuilds the index. Two empty slots are initialised; anything else unreadable is an error.
    pub fn open(mut slots: [I; 2], policy: CompactionPolicy) -> Result<(Self, OpenReport), Error> {
        policy.validate()?;
        let images = [read_all(&slots[0])?, read_all(&slots[1])?];
        let mut order: Vec<(u64, usize)> = (0..2)
            .filter_map(|slot| Header::decode(&images[slot]).map(|h| (h.generation, slot)))
            .collect();
        order.sort_unstable_by(|a, b| b.cmp(a));
        for (_, slot) in order {
            if let Some(found) = scan(slot, &images[slot])? {
                return Self::resume(slots, policy, slot, found);
            }
        }
        if images.iter().any(|image| image.len() as u64 > HEADER_LEN) {
            return Err(Error::NoValidSlot);
        }
        let header = Header {
            generation: 1,
            base_seq: 0,
            snapshot_end: HEADER_LEN,
        };
        slots[1].set_len(0)?;
        slots[1].flush()?;
        slots[0].set_len(0)?;
        slots[0].write_at(0, &header.encode())?;
        slots[0].flush()?;
        let store = Self::assemble(
            slots,
            policy,
            0,
            header.generation,
            HEADER_LEN,
            0,
            Index::default(),
        );
        let report = OpenReport {
            active: 0,
            generation: header.generation,
            torn_tail_at: None,
            initialised: true,
        };
        Ok((store, report))
    }

    fn resume(
        mut slots: [I; 2],
        policy: CompactionPolicy,
        slot: usize,
        found: Scan<'_>,
    ) -> Result<(Self, OpenReport), Error> {
        if found.torn_at.is_some() {
            slots[slot].set_len(found.valid_end)?;
            slots[slot].flush()?;
        }
        let mut index = Index::default();
        for (at, frame) in &found.frames {
            index.apply(*at, &frame.ops);
        }
        let generation = found.header.generation;
        let store = Self::assemble(
            slots,
            policy,
            slot,
            generation,
            found.valid_end,
            found.next_seq,
            index,
        );
        let report = OpenReport {
            active: slot,
            generation,
            torn_tail_at: found.torn_at,
            initialised: false,
        };
        Ok((store, report))
    }

    #[allow(clippy::too_many_arguments)]
    fn assemble(
        slots: [I; 2],
        policy: CompactionPolicy,
        active: usize,
        generation: u64,
        end: u64,
        next_seq: u64,
        index: Index,
    ) -> Self {
        Self {
            slots,
            active,
            generation,
            end,
            next_seq,
            index,
            policy,
            poisoned: false,
        }
    }

    pub(crate) fn guard(&self) -> Result<(), Error> {
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        Ok(())
    }

    /// The value stored under `key`.
    pub fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        self.guard()?;
        let Some(entry) = self.index.get(key) else {
            return Ok(None);
        };
        let mut value = vec![0u8; entry.len];
        self.slots[self.active].read_at(entry.offset, &mut value)?;
        Ok(Some(value))
    }

    /// The keys starting with `prefix`, in byte order.
    pub fn keys_with_prefix(&self, prefix: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
        self.guard()?;
        Ok(self
            .index
            .with_prefix(prefix)
            .map(|(key, _)| key.to_vec())
            .collect())
    }

    /// Applies `batch` atomically: one frame, written and flushed before the index changes. Then
    /// compacts if the policy says so.
    pub fn commit(&mut self, batch: &Batch) -> Result<(), Error> {
        self.guard()?;
        if batch.is_empty() {
            return Ok(());
        }
        let frame = encode_frame(self.next_seq, batch.ops())?;
        let parsed = parse_frame(&frame, 0, self.next_seq).ok_or(Error::TooLarge)?;
        let (at, active) = (self.end, self.active);
        let written = self.slots[active]
            .write_at(at, &frame)
            .and_then(|()| self.slots[active].flush());
        if let Err(err) = written {
            self.poisoned = true;
            return Err(err.into());
        }
        self.index.apply(at, &parsed.ops);
        self.end += frame.len() as u64;
        self.next_seq += 1;
        if self
            .policy
            .due(self.end - HEADER_LEN, self.index.live_bytes())
        {
            return self
                .compact()
                .map_err(|err| Error::CommittedButCompactionFailed(err.into()));
        }
        Ok(())
    }

    /// The store's figures.
    pub fn stats(&self) -> Stats {
        Stats {
            data_len: self.end - HEADER_LEN,
            live_bytes: self.index.live_bytes(),
            entries: self.index.len(),
            generation: self.generation,
        }
    }

    /// The slots, for an I/O layer that must act on them after a call (an IndexedDB image commits
    /// what a call flushed), and the index of the one in force.
    pub fn slots_mut(&mut self) -> (&mut [I; 2], usize) {
        (&mut self.slots, self.active)
    }

    /// Gives the slots back, for a reopen.
    pub fn into_slots(self) -> [I; 2] {
        self.slots
    }
}
