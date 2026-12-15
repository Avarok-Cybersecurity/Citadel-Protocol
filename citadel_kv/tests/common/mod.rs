//! Shared test machinery: a `BTreeMap` model, generated step sequences, and the crash runner.
#![allow(dead_code)]

pub mod crash_io;
pub mod purge_check;

use citadel_kv::{Batch, BlockIo, CompactionPolicy, Error, MemIo, Op, Purge, Store};
use crash_io::{CrashAt, CrashIo, Disk, SharedDisk};
use proptest::prelude::*;
use std::collections::BTreeMap;

pub type Model = BTreeMap<Vec<u8>, Vec<u8>>;

#[derive(Debug, Clone)]
pub enum Step {
    Commit(Batch),
    Compact,
    Reopen,
}

/// The keys whose dead bytes the test policy purges at once: a third of the generated ones, so
/// commits that purge, commits that do not, and crashes inside either all occur.
pub fn purged_key(key: &[u8]) -> bool {
    key.first() == Some(&b'a')
}

/// Small thresholds on purpose (test values, not production ones): compaction and multi-frame
/// snapshots must happen inside short generated sequences.
pub fn policy(min_bytes: u64) -> CompactionPolicy {
    CompactionPolicy {
        min_bytes,
        waste_num: 1,
        waste_den: 2,
        snapshot_frame_bytes: 48,
        purge: Purge::Keys(purged_key),
    }
}

pub fn apply_model(model: &mut Model, batch: &Batch) {
    for op in batch.ops() {
        match op {
            Op::Put { key, value } => drop(model.insert(key.clone(), value.clone())),
            Op::Delete { key } => drop(model.remove(key)),
            Op::DeletePrefix { prefix } => model.retain(|key, _| !key.starts_with(prefix)),
        }
    }
}

pub fn contents<I: BlockIo>(store: &Store<I>) -> Model {
    let keys = store.keys_with_prefix(&[]).expect("keys");
    keys.into_iter()
        .map(|key| {
            let value = store
                .get(&key)
                .expect("get")
                .expect("listed key has a value");
            (key, value)
        })
        .collect()
}

/// The model after each acknowledged commit: `states[i]` holds the first `i` commits.
pub fn states(steps: &[Step]) -> Vec<Model> {
    let mut out = vec![Model::new()];
    for step in steps {
        if let Step::Commit(batch) = step {
            let mut next = out.last().expect("non-empty").clone();
            apply_model(&mut next, batch);
            out.push(next);
        }
    }
    out
}

fn key() -> BoxedStrategy<Vec<u8>> {
    prop::collection::vec(prop::sample::select(vec![b'a', b'b', 0u8]), 0..3).boxed()
}

fn op() -> BoxedStrategy<Op> {
    prop_oneof![
        4 => (key(), prop::collection::vec(any::<u8>(), 0..24))
            .prop_map(|(key, value)| Op::Put { key, value }),
        2 => key().prop_map(|key| Op::Delete { key }),
        1 => key().prop_map(|prefix| Op::DeletePrefix { prefix }),
    ]
    .boxed()
}

pub fn steps(max: usize) -> BoxedStrategy<Vec<Step>> {
    let batch = prop::collection::vec(op(), 1..4).prop_map(|ops| {
        let mut batch = Batch::new();
        for op in ops {
            let _ = batch.push(op);
        }
        Step::Commit(batch)
    });
    let step = prop_oneof![8 => batch, 1 => Just(Step::Compact), 1 => Just(Step::Reopen)];
    prop::collection::vec(step, 1..max).boxed()
}

/// How a run ended: commits acknowledged, and whether it stopped inside one.
#[derive(Debug, Clone, Copy)]
pub struct Outcome {
    pub acked: usize,
    pub in_flight: bool,
    /// The generation in force when the run ended without a crash; 0 after a crash.
    pub generation: u64,
}

/// Runs `steps` on a fresh crash disk. Every error must come from the injected crash.
pub fn run(crash_at: CrashAt, policy: CompactionPolicy, steps: &[Step]) -> (SharedDisk, Outcome) {
    let disk = Disk::new(crash_at);
    let stop = |acked, in_flight, err: Error| {
        assert!(disk.borrow().crashed(), "error without a crash: {err}");
        Outcome {
            acked,
            in_flight,
            generation: 0,
        }
    };
    let mut store = match Store::open(CrashIo::pair(&disk), policy) {
        Ok((store, _)) => store,
        Err(err) => return (disk.clone(), stop(0, false, err)),
    };
    let mut acked = 0;
    for step in steps {
        match step {
            Step::Commit(batch) => match store.commit(batch) {
                Ok(()) => acked += 1,
                Err(err @ Error::CommittedButCompactionFailed(_)) => {
                    return (disk.clone(), stop(acked + 1, false, err))
                }
                Err(err) => return (disk.clone(), stop(acked, true, err)),
            },
            Step::Compact => {
                if let Err(err) = store.compact() {
                    return (disk.clone(), stop(acked, false, err));
                }
            }
            Step::Reopen => match Store::open(store.into_slots(), policy) {
                Ok((reopened, _)) => store = reopened,
                Err(err) => return (disk.clone(), stop(acked, false, err)),
            },
        }
    }
    let generation = store.stats().generation;
    (
        disk.clone(),
        Outcome {
            acked,
            in_flight: false,
            generation,
        },
    )
}

/// What recovering one crash showed.
#[derive(Debug, Clone, Copy)]
pub struct Recovered {
    pub torn_tail: bool,
    /// The commit in flight at the crash is in the recovered state.
    pub in_flight_landed: bool,
    /// The slot not chosen still held bytes: a compaction cut short, or one whose old slot was
    /// not yet emptied.
    pub other_slot_dirty: bool,
}

/// Opens the images a crash left and requires the acknowledged state (or that plus the commit in
/// flight), then requires a further commit to survive a reopen: a torn tail left in place would
/// hide it.
pub fn check_recovery(
    images: [Vec<u8>; 2],
    policy: CompactionPolicy,
    outcome: Outcome,
    states: &[Model],
) -> Recovered {
    let lens = [images[0].len(), images[1].len()];
    let (store, report) = Store::open(images.map(MemIo::new), policy).expect("recovery opens");
    let got = contents(&store);
    let before = &states[outcome.acked];
    let after = states.get(outcome.acked + 1).filter(|_| outcome.in_flight);
    assert!(
        &got == before || Some(&got) == after,
        "recovered {got:?}\nacked state {before:?}\nin-flight state {after:?}"
    );
    let recovered = Recovered {
        torn_tail: report.torn_tail_at.is_some(),
        in_flight_landed: Some(&got) == after && after != Some(before),
        // The slot in force holds at least its header, so both hold bytes when the other does.
        other_slot_dirty: lens[0] > 0 && lens[1] > 0,
    };
    let mut store = store;
    let mut marker = Batch::new();
    let _ = marker.put(b"\xffmarker".to_vec(), b"m".to_vec());
    store.commit(&marker).expect("commit after recovery");
    let (store, _) = Store::open(store.into_slots(), policy).expect("reopen after recovery");
    let mut expected = got;
    apply_model(&mut expected, &marker);
    assert_eq!(
        contents(&store),
        expected,
        "a commit after recovery was lost"
    );
    recovered
}

/// What a crash suite exercised, so a suite that silently stopped reaching a path fails.
#[derive(Debug, Default)]
pub struct Coverage {
    pub cases: u64,
    pub crash_points: u64,
    pub cases_with_compaction: u64,
    pub torn_tails: u64,
    pub in_flight_landed: u64,
    pub other_slot_dirty: u64,
}

impl Coverage {
    pub fn record(&mut self, recovered: Recovered) {
        self.crash_points += 1;
        self.torn_tails += u64::from(recovered.torn_tail);
        self.in_flight_landed += u64::from(recovered.in_flight_landed);
        self.other_slot_dirty += u64::from(recovered.other_slot_dirty);
    }

    pub fn assert_reached(&self) {
        eprintln!("{self:?}");
        assert!(
            self.cases_with_compaction * 4 >= self.cases,
            "compaction too rare: {self:?}"
        );
        assert!(self.torn_tails > 0, "no torn tail was recovered: {self:?}");
        assert!(
            self.in_flight_landed > 0,
            "no in-flight commit landed: {self:?}"
        );
        assert!(
            self.other_slot_dirty > 0,
            "no crash left the other slot dirty: {self:?}"
        );
    }
}
