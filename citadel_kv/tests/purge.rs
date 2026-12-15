//! A record the policy purges leaves no bytes behind once the commit that deleted or replaced it
//! has returned; other commits do not compact. Run the model suite for every sequence; these are
//! the single cases, each with a canary searched for in the raw slot images.

mod common;

use citadel_kv::{Batch, CompactionPolicy, MemIo, Op, Purge, Store};
use common::{contents, policy};

const CANARY: &[u8] = b"canary 5be1c0d7: the old value";

fn holds(image: &[u8], needle: &[u8]) -> bool {
    image.windows(needle.len()).any(|at| at == needle)
}

fn anywhere(store: &mut Store<MemIo>, needle: &[u8]) -> bool {
    let (slots, _) = store.slots_mut();
    slots.iter().any(|slot| holds(slot.bytes(), needle))
}

fn open(policy: CompactionPolicy) -> Store<MemIo> {
    Store::open([MemIo::new(vec![]), MemIo::new(vec![])], policy)
        .unwrap()
        .0
}

fn batch(ops: impl IntoIterator<Item = Op>) -> Batch {
    let mut batch = Batch::new();
    for op in ops {
        let _ = batch.push(op);
    }
    batch
}

fn put(key: &[u8], value: &[u8]) -> Op {
    Op::Put {
        key: key.to_vec(),
        value: value.to_vec(),
    }
}

fn delete(key: &[u8]) -> Op {
    Op::Delete { key: key.to_vec() }
}

/// `policy(u64::MAX)`: the waste threshold never compacts, so only the purge can.
#[test]
fn every_way_of_killing_a_purged_record_removes_its_bytes() {
    let kills: [(&str, Batch); 4] = [
        ("overwrite", batch([put(b"a1", b"new")])),
        ("delete", batch([delete(b"a1")])),
        (
            "delete prefix",
            batch([Op::DeletePrefix {
                prefix: b"a".to_vec(),
            }]),
        ),
        (
            "replaced and deleted in one batch",
            batch([put(b"a1", b"x"), delete(b"a1")]),
        ),
    ];
    for (what, kill) in kills {
        let mut store = open(policy(u64::MAX));
        store.commit(&batch([put(b"a1", CANARY)])).unwrap();
        store.commit(&batch([put(b"b1", b"kept")])).unwrap();
        assert!(
            anywhere(&mut store, CANARY),
            "{what}: the canary was never stored"
        );
        let generation = store.stats().generation;
        store.commit(&kill).unwrap();
        assert!(
            !anywhere(&mut store, CANARY),
            "{what}: the old value is still in a slot"
        );
        assert!(
            store.stats().generation > generation,
            "{what}: no compaction ran"
        );
        assert_eq!(
            store.get(b"b1").unwrap().as_deref(),
            Some(&b"kept"[..]),
            "{what}"
        );
    }
}

#[test]
fn new_records_and_unpurged_ones_do_not_compact() {
    let mut store = open(policy(u64::MAX));
    store.commit(&batch([put(b"a1", b"v")])).unwrap();
    store.commit(&batch([put(b"a2", b"v")])).unwrap();
    store.commit(&batch([put(b"b1", CANARY)])).unwrap();
    store.commit(&batch([put(b"b1", b"new")])).unwrap();
    store.commit(&batch([delete(b"a9")])).unwrap();
    assert_eq!(
        store.stats().generation,
        1,
        "a commit that killed nothing purged compacted"
    );
    // The boundary: a record the policy does not cover keeps its dead bytes until the threshold.
    assert!(anywhere(&mut store, CANARY));
}

/// A store left holding purged dead bytes (written before the purge existed, or a crash between
/// the commit and its compaction) is purged as it opens, and only then.
#[test]
fn a_store_opened_with_purged_dead_bytes_compacts_as_it_opens() {
    let unpurged = CompactionPolicy {
        purge: Purge::Nothing,
        ..policy(u64::MAX)
    };
    let mut store = open(unpurged);
    store.commit(&batch([put(b"a1", CANARY)])).unwrap();
    store.commit(&batch([delete(b"a1")])).unwrap();
    assert!(anywhere(&mut store, CANARY));
    let (store, report) = Store::open(store.into_slots(), unpurged).unwrap();
    assert!(
        !report.purged,
        "a store without a purge compacted as it opened"
    );
    let (mut store, report) = Store::open(store.into_slots(), policy(u64::MAX)).unwrap();
    assert!(report.purged);
    assert!(!anywhere(&mut store, CANARY));
    let (_, report) = Store::open(store.into_slots(), policy(u64::MAX)).unwrap();
    assert!(!report.purged, "a clean store compacted again");
}

/// Bytes in the slot not in force (a compaction cut short) are emptied as the store opens.
#[test]
fn bytes_left_in_the_other_slot_are_emptied_as_the_store_opens() {
    let mut store = open(policy(u64::MAX));
    store.commit(&batch([put(b"b1", b"v")])).unwrap();
    let [first, _] = store.into_slots();
    let (mut store, report) =
        Store::open([first, MemIo::new(CANARY.to_vec())], policy(u64::MAX)).unwrap();
    assert!(report.purged);
    assert!(!anywhere(&mut store, CANARY));
    assert_eq!(contents(&store).len(), 1);
}
