//! The window against a link of a fixed rate and round trip, fed as fast as the window allows.
use super::*;

const LEN: usize = 1_100;

/// What a link did with ten seconds of a sender that always has more.
struct Carried {
    bytes_per_second: usize,
    /// The longest wait in the queue once the window had a second to settle.
    worst_wait: Duration,
}

fn carry(bytes_per_ms: usize, round_trip: Duration) -> Carried {
    let start = Instant::now();
    let mut window = SendWindow::default();
    // Each datagram: when it was queued, when the link had sent it.
    let mut on_the_way: VecDeque<(Instant, Instant)> = VecDeque::new();
    let mut free_at = start;
    let (mut carried, mut worst_wait) = (0, Duration::ZERO);
    for ms in 0..10_000u64 {
        let now = start + Duration::from_millis(ms);
        while let Some((queued, left)) = on_the_way.front().copied() {
            if left + round_trip > now {
                break;
            }
            on_the_way.pop_front();
            carried += LEN;
            window.released(now, on_the_way.len() * LEN);
            if ms > 1_000 {
                worst_wait = worst_wait.max(left - queued);
            }
        }
        while window.has_room(on_the_way.len() * LEN) {
            free_at = free_at.max(now) + Duration::from_micros((LEN * 1_000 / bytes_per_ms) as u64);
            on_the_way.push_back((now, free_at));
            window.sent(now, LEN);
        }
    }
    Carried {
        bytes_per_second: carried / 10,
        worst_wait,
    }
}

#[test]
fn a_narrow_link_is_used_without_a_long_queue() {
    // 50 bytes a millisecond is 400 kbps.
    let carried = carry(50, Duration::from_millis(100));
    assert!(
        carried.bytes_per_second > 40_000,
        "{}",
        carried.bytes_per_second
    );
    assert!(
        carried.worst_wait < Duration::from_millis(200),
        "{:?}",
        carried.worst_wait
    );
}

#[test]
fn a_wide_link_is_not_held_back() {
    // 4 Mbps at 100 ms needs 50 KB on its way.
    let carried = carry(500, Duration::from_millis(100));
    assert!(
        carried.bytes_per_second > 400_000,
        "{}",
        carried.bytes_per_second
    );
}

#[test]
fn a_link_that_stops_gets_the_least_and_no_more() {
    let start = Instant::now();
    let mut window = SendWindow::default();
    window.sent(start, LEN);
    window.released(start + Duration::from_millis(20), 0);
    for round in 1..40 {
        let now = start + Duration::from_secs(round);
        window.sent(now, LEN);
        window.released(now + Duration::from_millis(900), 0);
        // The short time is forgotten in the end, so only the first rounds can shrink it.
        if round == 9 {
            assert!(!window.has_room(LEAST));
        }
    }
    assert!(window.has_room(LEAST - 1));
}
