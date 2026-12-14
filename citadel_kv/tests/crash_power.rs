//! Power loss: at a crash, writes since the last flush persist as any subset, each cut short at
//! any length. Every acknowledged commit survives; the one in flight is whole or absent.

mod common;

use common::crash_io::{CrashAt, Persist};
use common::{check_recovery, policy, run, states, steps, Coverage};
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use std::cell::RefCell;

#[test]
fn power_loss_keeps_flushed_commits() {
    let coverage = RefCell::new(Coverage::default());
    let mut runner = TestRunner::new(Config::with_cases(48));
    // Half the persisted writes land whole, so an in-flight commit can survive a power loss.
    let cut = prop_oneof![Just(255u8), any::<u8>()];
    let persist = (any::<bool>(), cut, any::<bool>()).prop_map(|(keep, cut, hole)| Persist {
        keep,
        cut,
        hole,
    });
    let choices = prop::collection::vec(persist, 1..32);
    let strategy = (steps(12), 0u64..300, choices);
    runner
        .run(&strategy, |(steps, min_bytes, choices)| {
            let policy = policy(min_bytes);
            let states = states(&steps);
            let (disk, full) = run(CrashAt::Never, policy, &steps);
            let (bytes, calls) = (disk.borrow().bytes_written(), disk.borrow().calls());
            let mut coverage = coverage.borrow_mut();
            coverage.cases += 1;
            coverage.cases_with_compaction += u64::from(full.generation > 1);
            for at in (0..=bytes)
                .map(CrashAt::Byte)
                .chain((0..=calls).map(CrashAt::Call))
            {
                let (disk, outcome) = run(at, policy, &steps);
                let images = disk
                    .borrow()
                    .after_power_loss(|i| choices[i % choices.len()]);
                coverage.record(check_recovery(images, policy, outcome, &states));
            }
            Ok(())
        })
        .unwrap();
    coverage.borrow().assert_reached();
}
