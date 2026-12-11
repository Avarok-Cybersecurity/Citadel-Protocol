use super::*;

const MIN: Duration = Duration::from_secs(60);

#[test]
fn a_quiet_route_is_due_after_the_idle_time() {
    let mut clock = IdleClock::new(7);
    assert!(!clock.sample(7, TURN_IDLE_RELEASE - MIN, false));
    assert!(clock.sample(7, MIN, false));
}

#[test]
fn a_message_restarts_the_quiet_time() {
    let mut clock = IdleClock::new(0);
    assert!(!clock.sample(0, TURN_IDLE_RELEASE - MIN, false));
    assert!(!clock.sample(1, MIN, false));
    assert!(!clock.sample(1, TURN_IDLE_RELEASE - MIN, false));
    assert!(clock.sample(1, MIN, false));
}

#[test]
fn a_held_route_is_kept_and_released_when_the_hold_ends() {
    let mut clock = IdleClock::new(0);
    assert!(!clock.sample(0, 3 * TURN_IDLE_RELEASE, true));
    assert!(clock.sample(0, Duration::ZERO, false));
}

#[test]
fn holds_count_until_the_last_is_dropped() {
    let slot = Arc::new(ReleaseSlot::default());
    let first = PathHold::new(slot.clone());
    let second = PathHold::new(slot.clone());
    drop(first);
    assert!(slot.is_held());
    drop(second);
    assert!(!slot.is_held());
}

#[test]
fn a_request_is_taken_once() {
    let slot = ReleaseSlot::default();
    slot.request();
    assert!(slot.take());
    assert!(!slot.take());
}
