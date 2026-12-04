use super::*;

const POLICY: DirectPathPolicy = DirectPathPolicy {
    probe_interval: Duration::from_secs(2),
    probe_timeout: Duration::from_secs(10),
    ack_timeout: Duration::from_secs(8),
};

fn s(secs: u64) -> Duration {
    Duration::from_secs(secs)
}

fn probe_nonce(step: ProbeStep) -> u64 {
    match step {
        ProbeStep::Probe(nonce) => nonce,
        other => panic!("expected a probe, got {other:?}"),
    }
}

#[test]
fn a_candidate_is_promoted_only_once_its_own_probe_is_answered() {
    let mut probe = DirectProbe::new(POLICY, 100, s(0));
    let nonce = probe_nonce(probe.on_tick(s(0), None));
    assert_eq!(probe.on_tick(s(1), None), ProbeStep::Wait);
    assert!(!probe.is_promoted());
    assert_eq!(
        probe.on_answer(nonce + 7, s(1)),
        ProbeStep::Wait,
        "an answer to a probe never sent promotes nothing"
    );
    assert!(!probe.is_promoted());
    assert_eq!(probe.on_answer(nonce, s(1)), ProbeStep::Promote);
    assert!(probe.is_promoted());
    assert_eq!(
        probe.on_answer(nonce, s(1)),
        ProbeStep::Wait,
        "an answer counts once"
    );
}

#[test]
fn a_candidate_whose_probes_never_return_is_abandoned_not_promoted() {
    let mut probe = DirectProbe::new(POLICY, 1, s(0));
    let mut sent = 0;
    for t in 0..10 {
        match probe.on_tick(s(t), None) {
            ProbeStep::Probe(_) => sent += 1,
            ProbeStep::Wait => {}
            other => panic!("at {t}s: {other:?}"),
        }
    }
    assert_eq!(sent, 5, "a probe every interval while waiting");
    assert_eq!(probe.on_tick(s(10), None), ProbeStep::Abandon);
    assert!(!probe.is_promoted());
}

#[test]
fn a_promoted_route_is_demoted_when_its_probes_stop_returning() {
    let mut probe = DirectProbe::new(POLICY, 1, s(0));
    let first = probe_nonce(probe.on_tick(s(0), None));
    assert_eq!(probe.on_answer(first, s(0)), ProbeStep::Promote);
    let second = probe_nonce(probe.on_tick(s(2), None));
    assert_eq!(probe.on_answer(second, s(3)), ProbeStep::Wait);
    // Answered at 3 s; nothing after.
    for t in 4..13 {
        assert!(
            !matches!(probe.on_tick(s(t), None), ProbeStep::Demote(_)),
            "not yet at {t}s"
        );
    }
    assert_eq!(
        probe.on_tick(s(13), None),
        ProbeStep::Demote(DemoteReason::ProbeTimeout)
    );
}

#[test]
fn a_promoted_route_is_demoted_when_a_message_waits_too_long_for_its_ack() {
    let mut probe = DirectProbe::new(POLICY, 1, s(0));
    let nonce = probe_nonce(probe.on_tick(s(0), None));
    assert_eq!(probe.on_answer(nonce, s(0)), ProbeStep::Promote);
    assert!(!matches!(
        probe.on_tick(s(1), Some(s(7))),
        ProbeStep::Demote(_)
    ));
    assert_eq!(
        probe.on_tick(s(1), Some(s(8))),
        ProbeStep::Demote(DemoteReason::AckTimeout),
        "probes still answer, yet a message went unacknowledged for the whole ack timeout"
    );
}

#[test]
fn an_old_answer_from_a_settled_probe_does_not_refresh_the_route() {
    let mut probe = DirectProbe::new(POLICY, 1, s(0));
    let a = probe_nonce(probe.on_tick(s(0), None));
    let b = probe_nonce(probe.on_tick(s(2), None));
    assert_eq!(probe.on_answer(b, s(2)), ProbeStep::Promote);
    assert_eq!(probe.on_answer(a, s(11)), ProbeStep::Wait);
    assert_eq!(
        probe.on_tick(s(12), None),
        ProbeStep::Demote(DemoteReason::ProbeTimeout),
        "settled by b's answer, a's late copy is ignored"
    );
}

#[test]
fn a_policy_needs_every_threshold_and_an_interval_below_the_timeout() {
    assert!(DirectPathPolicy::new(s(2), s(10), s(10)).is_ok());
    assert!(DirectPathPolicy::new(s(0), s(10), s(10)).is_err());
    assert!(DirectPathPolicy::new(s(2), s(10), s(0)).is_err());
    assert!(DirectPathPolicy::new(s(10), s(10), s(10)).is_err());
    assert_eq!(
        DirectPathPolicy::new(s(2), s(10), s(10)).unwrap(),
        DirectPathPolicy::CONSERVATIVE
    );
}

#[test]
fn a_probe_interval_that_no_ack_timeout_can_outlast_is_refused() {
    assert!(DirectPathPolicy::new(s(2), s(10), s(2)).is_err());
    assert!(DirectPathPolicy::new(s(2), s(10), s(3)).is_ok());
}

#[cfg(not(target_family = "wasm"))]
#[test]
fn natively_the_policy_keeps_alive_each_interval_and_gives_up_at_the_shorter_timeout() {
    let liveness = POLICY.liveness().unwrap();
    assert_eq!(liveness.keep_alive(), s(2));
    assert_eq!(liveness.idle_timeout(), s(8));
    let conservative = DirectPathPolicy::CONSERVATIVE.liveness().unwrap();
    assert_eq!(conservative.keep_alive(), s(2));
    assert_eq!(conservative.idle_timeout(), s(10));
}
