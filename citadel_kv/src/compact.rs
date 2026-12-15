//! Compaction: the live records rewritten into the other slot, which takes over only once durable.

use crate::codec::{encode_frame, parse_frame, Header, HEADER_LEN};
use crate::index::Index;
use crate::{BlockIo, Error, Op, Store};
use alloc::vec;
use alloc::vec::Vec;

impl<I: BlockIo> Store<I> {
    /// Rewrites the live records into the other slot and switches to it. A crash at any point
    /// leaves the old slot in force or the new one complete. Any failure poisons the store.
    pub fn compact(&mut self) -> Result<(), Error> {
        self.guard()?;
        let outcome = self.compact_into(1 - self.active);
        if outcome.is_err() {
            self.poisoned = true;
        }
        outcome
    }

    fn compact_into(&mut self, target: usize) -> Result<(), Error> {
        let [first, second] = &mut self.slots;
        let (source, dest) = if target == 1 {
            (&*first, second)
        } else {
            (&*second, first)
        };
        dest.set_len(0)?;
        let mut writer = SnapshotWriter {
            dest,
            index: Index::default(),
            pos: HEADER_LEN,
            seq: self.next_seq,
            ops: Vec::new(),
            pending_bytes: 0,
            frame_bytes: self.policy.snapshot_frame_bytes,
        };
        for (key, entry) in self.index.with_prefix(&[]) {
            let mut value = vec![0u8; entry.len];
            source.read_at(entry.offset, &mut value)?;
            writer.push(Op::Put {
                key: key.to_vec(),
                value,
            })?;
        }
        writer.emit()?;
        writer.dest.flush()?;
        let header = Header {
            generation: self.generation + 1,
            base_seq: self.next_seq,
            snapshot_end: writer.pos,
        };
        writer.dest.write_at(0, &header.encode())?;
        writer.dest.flush()?;
        let (end, next_seq, index) = (writer.pos, writer.seq, writer.index);
        let old = self.active;
        self.active = target;
        self.generation = header.generation;
        self.end = end;
        self.next_seq = next_seq;
        self.index = index;
        self.slots[old].set_len(0)?;
        self.slots[old].flush()?;
        Ok(())
    }
}

struct SnapshotWriter<'a, I: BlockIo> {
    dest: &'a mut I,
    index: Index,
    pos: u64,
    seq: u64,
    ops: Vec<Op>,
    pending_bytes: u64,
    frame_bytes: u64,
}

impl<I: BlockIo> SnapshotWriter<'_, I> {
    fn push(&mut self, op: Op) -> Result<(), Error> {
        self.pending_bytes += crate::codec::op_len(&op) as u64;
        self.ops.push(op);
        if self.pending_bytes >= self.frame_bytes {
            self.emit()?;
        }
        Ok(())
    }

    fn emit(&mut self) -> Result<(), Error> {
        if self.ops.is_empty() {
            return Ok(());
        }
        let frame = encode_frame(self.seq, &self.ops)?;
        let parsed = parse_frame(&frame, 0, self.seq).ok_or(Error::TooLarge)?;
        self.dest.write_at(self.pos, &frame)?;
        self.index.apply(self.pos, &parsed.ops);
        self.pos += frame.len() as u64;
        self.seq += 1;
        self.ops.clear();
        self.pending_bytes = 0;
        Ok(())
    }
}
