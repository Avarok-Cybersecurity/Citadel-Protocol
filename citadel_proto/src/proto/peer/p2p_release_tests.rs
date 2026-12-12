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

mod due {
    use super::*;
    use crate::proto::peer::p2p_path::P2pRoute;
    use crate::proto::peer::p2p_rearm::PathControl;
    use citadel_io::tokio;
    use std::sync::atomic::AtomicUsize;

    const TURN: P2pRoute = P2pRoute::Turn {
        relayed_both: false,
    };
    const SHORT: Duration = Duration::from_millis(300);

    async fn resolves(due: impl std::future::Future<Output = ()>) -> bool {
        tokio::time::timeout(SHORT, due).await.is_ok()
    }

    #[tokio::test]
    async fn an_asked_release_waits_for_the_route_to_be_on_turn() {
        let cell = P2pPathCell::server_relayed();
        cell.release_slot().request();
        let due = release_due(&cell);
        tokio::pin!(due);
        assert!(!resolves(&mut due).await, "nothing to release off TURN");
        cell.set(TURN);
        assert!(resolves(due).await, "due once the route is on TURN");
    }

    #[tokio::test(start_paused = true)]
    async fn a_quiet_turn_route_comes_due_and_a_hold_keeps_it() {
        let cell = P2pPathCell::server_relayed();
        cell.set(TURN);
        let control = PathControl::new(cell.clone());
        let hold = control.hold();
        let due = release_due(&cell);
        tokio::pin!(due);
        let past_idle = TURN_IDLE_RELEASE + 2 * IDLE_CHECK;
        assert!(
            tokio::time::timeout(past_idle, &mut due).await.is_err(),
            "held"
        );
        drop(hold);
        assert!(
            tokio::time::timeout(IDLE_CHECK, due).await.is_ok(),
            "due as the hold ends"
        );
    }

    #[tokio::test]
    async fn release_when_due_cuts_once_and_leaves_the_request_for_the_campaign() {
        let cell = P2pPathCell::server_relayed();
        cell.set(TURN);
        let control = PathControl::new(cell.clone());
        assert!(control.release(), "a TURN route is released");
        let cuts = AtomicUsize::new(0);
        let cut = || {
            cuts.fetch_add(1, Ordering::SeqCst);
        };
        let carried = tokio::time::timeout(SHORT, release_when_due(&cell, &cut)).await;
        assert!(carried.is_err(), "it never returns");
        assert_eq!(cuts.load(Ordering::SeqCst), 1);
        assert!(cell.release_slot().take(), "the request is left set");
    }

    #[test]
    fn only_a_turn_route_is_released_and_udp_is_asked_back_only_off_p2p() {
        let cell = P2pPathCell::server_relayed();
        let control = PathControl::new(cell.clone());
        assert!(!control.release(), "the server relay is left as it is");
        control.restore_udp_on_retry();
        assert_eq!(cell.rearm().take_udp(), (false, true), "UDP, no retry");
        cell.set(P2pRoute::Direct);
        assert!(!control.release(), "a direct route is left as it is");
        control.restore_udp_on_retry();
        assert_eq!(
            cell.rearm().take_udp(),
            (false, false),
            "nothing on a P2P path"
        );
        assert!(!cell.release_slot().take());
    }
}
