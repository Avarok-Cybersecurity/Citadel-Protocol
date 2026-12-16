//! The anti-replay window: a genuine packet held back by many later ones is still accepted, a
//! replay is still refused, and a container stored before the window grew still loads.

use crate::replay_attack_container::{AntiReplayAttackContainer, HISTORY_LEN};
use crate::replay_window::{ReplayWindow, Verdict};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};

#[test]
fn a_packet_overtaken_by_all_but_the_window_is_accepted_once() {
    let ara = AntiReplayAttackContainer::default();
    let late = 0;
    for pid in 1..HISTORY_LEN {
        assert!(ara.on_pid_received(pid));
    }
    assert!(
        ara.on_pid_received(late),
        "the late genuine packet was refused"
    );
    assert!(!ara.on_pid_received(late), "its replay was accepted");
    assert!(ara.on_pid_received(HISTORY_LEN));
    assert!(
        !ara.on_pid_received(late),
        "a PID a whole window below the highest was accepted"
    );
}

#[test]
fn the_floor_is_exactly_history_len_below_the_highest() {
    let mut window = ReplayWindow::default();
    let highest = 3 * HISTORY_LEN + 17;
    assert_eq!(window.accept(highest), Verdict::Fresh);
    let floor = highest + 1 - HISTORY_LEN;
    assert_eq!(window.accept(floor - 1), Verdict::BelowFloor { floor });
    assert_eq!(window.accept(floor), Verdict::Fresh);
    assert_eq!(window.accept(floor), Verdict::Duplicate);
}

/// The bits of PIDs that fall below the floor are cleared as the window moves, so a PID that
/// lands on the same bit a window later is fresh, and a seen one inside the window is not.
#[test]
fn advancing_clears_exactly_the_bits_that_left_the_window() {
    for step in [
        1,
        63,
        64,
        65,
        1000,
        HISTORY_LEN - 1,
        HISTORY_LEN,
        5 * HISTORY_LEN,
    ] {
        let mut window = ReplayWindow::default();
        let mut pid = 0;
        while pid < 3 * HISTORY_LEN {
            assert_eq!(window.accept(pid), Verdict::Fresh, "step {step}, pid {pid}");
            pid += step;
        }
        let highest = window.high_water() - 1;
        let floor = window.high_water().saturating_sub(HISTORY_LEN);
        let expected: Vec<u64> = (floor..=highest)
            .filter(|p| p.is_multiple_of(step))
            .collect();
        assert_eq!(window.seen().collect::<Vec<_>>(), expected, "step {step}");
        for seen in expected {
            assert_eq!(window.accept(seen), Verdict::Duplicate, "step {step}");
        }
    }
}

/// The container as it was stored while the window was a set of PIDs.
#[derive(Serialize, Deserialize)]
#[serde(rename = "AntiReplayAttackContainer")]
struct SetWindowContainer {
    history: Mutex<(u64, HashSet<u64>)>,
    counter_out: AtomicU64,
}

#[test]
fn a_container_stored_by_the_set_window_loads() {
    let stored = SetWindowContainer {
        history: Mutex::new((
            2_000,
            (980..2_000u64).filter(|p| !p.is_multiple_of(3)).collect(),
        )),
        counter_out: AtomicU64::new(77),
    };
    let bytes = bincode::serialize(&stored).unwrap();
    let ara: AntiReplayAttackContainer = citadel_io::decode::deserialize(&bytes).unwrap();

    assert_eq!(ara.get_next_pid(), 77);
    assert!(
        !ara.on_pid_received(1_000),
        "a PID it had seen was accepted again"
    );
    assert!(
        ara.on_pid_received(999),
        "a PID it had not seen was refused"
    );
    assert!(ara.on_pid_received(2_000));
}

#[test]
fn a_container_stored_now_loads_into_the_set_window_and_back() {
    let ara = AntiReplayAttackContainer::default();
    for pid in (0..3_000).filter(|p: &u64| !p.is_multiple_of(5)) {
        assert!(ara.on_pid_received(pid));
    }
    let _ = ara.get_next_pid();
    let bytes = bincode::serialize(&ara).unwrap();

    let old: SetWindowContainer = citadel_io::decode::deserialize(&bytes).unwrap();
    let (high_water, seen) = &*old.history.lock();
    assert_eq!(*high_water, 3_000);
    assert_eq!(seen.len(), 2_400);
    assert_eq!(old.counter_out.load(Ordering::Relaxed), 1);

    let again: AntiReplayAttackContainer = citadel_io::decode::deserialize(&bytes).unwrap();
    assert!(!again.on_pid_received(1));
    assert!(again.on_pid_received(5));
    assert_eq!(bincode::serialize(&again).unwrap().len(), bytes.len() + 8);
}
