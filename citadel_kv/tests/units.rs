//! Format, recovery verdicts, poisoning and policy, one property each.

mod common;

use citadel_kv::codec::{encode_frame, parse_frame, Header, HEADER_LEN};
use citadel_kv::{Batch, BlockIo, CompactionPolicy, Error, IoError, MemIo, Op, Purge, Store};
use common::{contents, policy};

fn empty() -> [MemIo; 2] {
    [MemIo::new(vec![]), MemIo::new(vec![])]
}

fn put(key: &[u8], value: &[u8]) -> Batch {
    let mut batch = Batch::new();
    let _ = batch.put(key.to_vec(), value.to_vec());
    batch
}

#[test]
fn header_rejects_any_flipped_byte() {
    let header = Header {
        generation: 7,
        base_seq: 3,
        snapshot_end: 200,
    };
    let bytes = header.encode();
    assert_eq!(Header::decode(&bytes), Some(header));
    for at in 0..bytes.len() {
        let mut bad = bytes;
        bad[at] ^= 0x01;
        assert_eq!(Header::decode(&bad), None, "flip at {at} accepted");
    }
}

#[test]
fn frame_rejects_any_flipped_byte_and_wrong_seq() {
    let ops = [
        Op::Put {
            key: b"k".to_vec(),
            value: b"value".to_vec(),
        },
        Op::Delete {
            key: b"gone".to_vec(),
        },
        Op::DeletePrefix {
            prefix: b"p/".to_vec(),
        },
    ];
    let frame = encode_frame(9, &ops).unwrap();
    let parsed = parse_frame(&frame, 0, 9).expect("own frame parses");
    assert_eq!((parsed.len, parsed.ops.len()), (frame.len(), 3));
    assert!(parse_frame(&frame, 0, 10).is_none());
    for at in 0..frame.len() {
        let mut bad = frame.clone();
        bad[at] ^= 0x01;
        assert!(parse_frame(&bad, 0, 9).is_none(), "flip at {at} accepted");
    }
}

fn three_commits() -> [MemIo; 2] {
    let (mut store, _) = Store::open(empty(), policy(u64::MAX)).unwrap();
    for (key, value) in [(b"a", b"1"), (b"b", b"2"), (b"c", b"3")] {
        store.commit(&put(key, value)).unwrap();
    }
    store.into_slots()
}

#[test]
fn damage_before_a_valid_frame_is_corrupt_not_torn() {
    let [slot, other] = three_commits();
    let mut bytes = slot.bytes().to_vec();
    let first_len = parse_frame(&bytes, HEADER_LEN as usize, 0).unwrap().len;
    // Inside the second frame's body; the third frame still verifies after it.
    let target = HEADER_LEN as usize + first_len + 14;
    bytes[target] ^= 0xFF;
    let opened = Store::open([MemIo::new(bytes), other], policy(u64::MAX));
    assert!(
        matches!(opened, Err(Error::Corrupt { slot: 0, .. })),
        "{:?}",
        opened.err()
    );
}

#[test]
fn a_torn_last_frame_is_cut_and_the_rest_kept() {
    let [slot, other] = three_commits();
    let mut bytes = slot.bytes().to_vec();
    bytes.truncate(bytes.len() - 1);
    let (store, report) = Store::open([MemIo::new(bytes), other], policy(u64::MAX)).unwrap();
    assert!(report.torn_tail_at.is_some());
    let keys: Vec<_> = contents(&store).into_keys().collect();
    assert_eq!(keys, vec![b"a".to_vec(), b"b".to_vec()]);
}

#[test]
fn a_torn_first_header_initialises_but_data_without_a_header_is_refused() {
    let (_, report) =
        Store::open([MemIo::new(vec![7; 30]), MemIo::new(vec![])], policy(0)).unwrap();
    assert!(report.initialised);
    let refused = Store::open([MemIo::new(vec![7; 100]), MemIo::new(vec![])], policy(0));
    assert!(matches!(refused, Err(Error::NoValidSlot)));
}

/// Fails every write after `ok_writes` of them.
struct FailingIo {
    inner: MemIo,
    ok_writes: usize,
}

impl BlockIo for FailingIo {
    fn len(&self) -> Result<u64, IoError> {
        self.inner.len()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), IoError> {
        self.inner.read_at(offset, buf)
    }
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), IoError> {
        if self.ok_writes == 0 {
            return Err(IoError::new("injected"));
        }
        self.ok_writes -= 1;
        self.inner.write_at(offset, data)
    }
    fn set_len(&mut self, len: u64) -> Result<(), IoError> {
        self.inner.set_len(len)
    }
    fn flush(&mut self) -> Result<(), IoError> {
        self.inner.flush()
    }
}

#[test]
fn a_failed_write_poisons_the_store() {
    let slots = [0, 1].map(|_| FailingIo {
        inner: MemIo::new(vec![]),
        ok_writes: 1,
    });
    let (mut store, _) = Store::open(slots, policy(u64::MAX)).unwrap();
    assert!(matches!(store.commit(&put(b"k", b"v")), Err(Error::Io(_))));
    assert_eq!(store.get(b"k"), Err(Error::Poisoned));
    assert_eq!(store.commit(&put(b"k", b"v")), Err(Error::Poisoned));
}

#[test]
fn policy_refuses_what_cannot_work_and_computes_due() {
    let base = CompactionPolicy {
        min_bytes: 100,
        waste_num: 1,
        waste_den: 2,
        snapshot_frame_bytes: 1,
        purge: Purge::Nothing,
    };
    assert!(base.validate().is_ok());
    for bad in [
        CompactionPolicy {
            waste_den: 0,
            ..base
        },
        CompactionPolicy {
            waste_num: 0,
            ..base
        },
        CompactionPolicy {
            waste_num: 3,
            ..base
        },
        CompactionPolicy {
            snapshot_frame_bytes: 0,
            ..base
        },
    ] {
        assert!(matches!(bad.validate(), Err(Error::InvalidPolicy(_))));
        assert!(Store::open(empty(), bad).is_err());
    }
    assert!(!base.due(99, 0), "below the floor");
    assert!(base.due(100, 50), "exactly half wasted");
    assert!(!base.due(100, 51), "less than half wasted");
    assert!(base.due(u64::MAX, 0), "no overflow");
}

/// A purge whose compaction fails still leaves its commit durable, and says so: the frame is
/// flushed when the compaction's barrier never came.
#[test]
fn a_failed_purge_reports_its_commit_durable() {
    let [first, second] = [3, 0].map(|ok_writes| FailingIo {
        inner: MemIo::new(vec![]),
        ok_writes,
    });
    let (mut store, _) = Store::open([first, second], policy(u64::MAX)).unwrap();
    store.commit(&put(b"a", b"old")).unwrap();
    let mut delete = Batch::new();
    let _ = delete.delete(b"a".to_vec());
    let failed = store.commit(&delete);
    assert!(
        matches!(failed, Err(Error::CommittedButCompactionFailed(_))),
        "{failed:?}"
    );
    let images = store.into_slots().map(|slot| slot.inner);
    let (store, _) = Store::open(images, policy(u64::MAX)).unwrap();
    assert!(contents(&store).is_empty(), "the durable delete was lost");
}
