//! A write costs about the size of its record, not of the store: the property the whole-account
//! rewrite lacked (citadel_user `file_io_backend.rs`, O(account) per write).

use citadel_kv::codec::FRAME_OVERHEAD;
use citadel_kv::{Batch, BlockIo, CompactionPolicy, IoError, MemIo, Purge, Store};
use std::cell::Cell;
use std::rc::Rc;

/// Counts the bytes written through it.
struct CountingIo {
    inner: MemIo,
    written: Rc<Cell<u64>>,
}

impl BlockIo for CountingIo {
    fn len(&self) -> Result<u64, IoError> {
        self.inner.len()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), IoError> {
        self.inner.read_at(offset, buf)
    }
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), IoError> {
        self.written.set(self.written.get() + data.len() as u64);
        self.inner.write_at(offset, data)
    }
    fn set_len(&mut self, len: u64) -> Result<(), IoError> {
        self.inner.set_len(len)
    }
    fn flush(&mut self) -> Result<(), IoError> {
        self.inner.flush()
    }
}

const WRITES: u64 = 2000;
const VALUE: usize = 100;
const KEY: usize = 8;
const RECORD: u64 = (FRAME_OVERHEAD + 9 + KEY + VALUE) as u64;

fn store(min_bytes: u64) -> (Store<CountingIo>, Rc<Cell<u64>>) {
    let written = Rc::new(Cell::new(0));
    let slots = [0, 1].map(|_| CountingIo {
        inner: MemIo::new(vec![]),
        written: written.clone(),
    });
    // A production-sized floor is not needed to show the bound; 1/2 waste is the proposed ratio.
    let policy = CompactionPolicy {
        min_bytes,
        waste_num: 1,
        waste_den: 2,
        snapshot_frame_bytes: 4096,
        purge: Purge::Nothing,
    };
    (Store::open(slots, policy).unwrap().0, written)
}

fn put(store: &mut Store<CountingIo>, key: u64) {
    let mut batch = Batch::new();
    let _ = batch.put(key.to_be_bytes().to_vec(), vec![0xAB; VALUE]);
    store.commit(&batch).unwrap();
}

#[test]
fn distinct_keys_cost_one_record_each() {
    let (mut store, written) = store(1 << 20);
    for key in 0..WRITES {
        put(&mut store, key);
    }
    let per_write = (written.get() - 64) / WRITES;
    // The legacy path rewrites every earlier record on each write: ~WRITES/2 records per write.
    eprintln!(
        "bytes per write: {per_write} (record {RECORD}); legacy ≈ {}",
        RECORD * WRITES / 2
    );
    assert_eq!(per_write, RECORD);
}

#[test]
fn overwrites_stay_bounded_with_compaction() {
    let (mut store, written) = store(16 * 1024);
    for round in 0..WRITES {
        put(&mut store, round % 10);
    }
    let per_write = written.get() / WRITES;
    let stats = store.stats();
    eprintln!(
        "bytes per write: {per_write}; slot data {} for {} live",
        stats.data_len, stats.live_bytes
    );
    assert!(
        per_write <= 2 * RECORD,
        "amortised cost {per_write} > 2 × {RECORD}"
    );
    assert!(
        stats.data_len <= 16 * 1024 + RECORD,
        "slot grew to {}",
        stats.data_len
    );
    assert!(stats.generation > 1, "compaction never ran");
}
