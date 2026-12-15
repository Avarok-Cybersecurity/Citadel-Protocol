//! Process kill at every byte boundary and before every mutating call: recovery yields the
//! acknowledged state, or that plus the commit in flight, and nothing else.

mod common;

use common::crash_io::CrashAt;
use common::{check_recovery, policy, run, states, steps, Coverage};
use proptest::test_runner::{Config, TestRunner};
use std::cell::RefCell;

#[test]
fn kill_at_every_byte_and_call() {
    let coverage = RefCell::new(Coverage::default());
    let mut runner = TestRunner::new(Config::with_cases(48));
    let strategy = (steps(12), 0u64..300);
    runner
        .run(&strategy, |(steps, min_bytes)| {
            let policy = policy(min_bytes);
            let states = states(&steps);
            let (disk, full) = run(CrashAt::Never, policy, &steps);
            let (bytes, calls) = (disk.borrow().bytes_written(), disk.borrow().calls());
            assert_eq!(full.acked, states.len() - 1);
            let mut coverage = coverage.borrow_mut();
            coverage.cases += 1;
            coverage.cases_with_compaction += u64::from(full.generation > 1);
            for at in (0..=bytes)
                .map(CrashAt::Byte)
                .chain((0..=calls).map(CrashAt::Call))
            {
                let (disk, outcome) = run(at, policy, &steps);
                let images = disk.borrow().after_kill();
                coverage.record(check_recovery(images, policy, outcome, &states));
            }
            Ok(())
        })
        .unwrap();
    coverage.borrow().assert_reached();
}
