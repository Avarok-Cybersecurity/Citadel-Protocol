//! A policy is refused unless a probe has time to be answered, and a silent client is probed
//! after one interval and given up on after the timeout.

use super::*;

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn ns(d: Duration) -> i64 {
    d.as_nanos() as i64
}

#[test]
fn a_policy_without_room_for_a_probe_is_refused() {
    for (interval, timeout) in [
        (secs(0), secs(10)),
        (secs(10), secs(10)),
        (secs(11), secs(10)),
    ] {
        let err = KeepAlivePolicy::new(interval, timeout).unwrap_err();
        assert_eq!(err.code(), ErrorCode::KeepAlivePolicyInvalid);
    }
    assert!(KeepAlivePolicy::new(secs(10), secs(30)).is_ok());
}

#[test]
fn a_silent_client_is_probed_then_given_up_on() {
    let policy = KeepAlivePolicy::new(secs(10), secs(30)).unwrap();
    assert_eq!(policy.liveness(0), Liveness::Heard);
    assert_eq!(policy.liveness(ns(secs(10))), Liveness::Heard);
    assert_eq!(policy.liveness(ns(secs(10)) + 1), Liveness::Probe);
    assert_eq!(policy.liveness(ns(secs(30))), Liveness::Probe);
    assert_eq!(policy.liveness(ns(secs(30)) + 1), Liveness::Gone);
    // A clock that went backwards reads as just heard.
    assert_eq!(policy.liveness(-5), Liveness::Heard);
}
