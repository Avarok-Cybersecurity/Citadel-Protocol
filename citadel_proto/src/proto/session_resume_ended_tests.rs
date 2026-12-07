//! A session that ENDED keeps its resume token for the admission grace: its client's
//! reconnect within it is not asked the check again; after it, or with the token spent, it is.
//! Every instant is explicit, so none of this waits on a clock.
use super::*;

const GRACE: Duration = Duration::from_secs(900);
const KEY: SessionKey = SessionKey {
    cid: 7,
    device: citadel_user::device_cert::FIRST_DEVICE,
};
/// Another account's session.
const OTHER: SessionKey = SessionKey {
    cid: 8,
    device: citadel_user::device_cert::FIRST_DEVICE,
};
/// Another device of the same account.
const SIBLING: SessionKey = SessionKey {
    cid: 7,
    device: [2; 16],
};

fn ended(token: ResumeToken, at: Instant) -> EndedSessions {
    let mut ended = EndedSessions::default();
    ended.on_session_end(KEY, token, at, GRACE);
    ended
}

#[test]
fn a_resume_within_the_grace_is_recognised() {
    let token = ResumeToken::generate();
    let at = Instant::now();
    let ended = ended(token, at);
    assert!(ended.recognises(KEY, &token, at));
    assert!(ended.recognises(KEY, &token, at + GRACE - Duration::from_millis(1)));
}

#[test]
fn after_the_grace_it_is_not() {
    let token = ResumeToken::generate();
    let at = Instant::now();
    let ended = ended(token, at);
    assert!(!ended.recognises(KEY, &token, at + GRACE));
    assert!(!ended.recognises(KEY, &token, at + GRACE + Duration::from_secs(1)));
}

#[test]
fn a_token_is_spent_once_a_session_for_its_cid_is_admitted() {
    let first = ResumeToken::generate();
    let at = Instant::now();
    let mut ended = ended(first, at);
    ended.on_session_admitted(KEY);
    assert!(
        !ended.recognises(KEY, &first, at),
        "a spent token was honoured"
    );

    // The session the resume admitted ends in turn: only ITS token counts, never the first.
    let second = ResumeToken::generate();
    ended.on_session_end(KEY, second, at, GRACE);
    assert!(ended.recognises(KEY, &second, at));
    assert!(
        !ended.recognises(KEY, &first, at),
        "a reused token was honoured"
    );
}

#[test]
fn a_token_counts_only_for_its_own_cid() {
    let token = ResumeToken::generate();
    let at = Instant::now();
    let ended = ended(token, at);
    assert!(!ended.recognises(OTHER, &token, at));
    assert!(!ended.recognises(KEY, &ResumeToken::generate(), at));
}

#[test]
fn a_zero_grace_remembers_nothing() {
    let token = ResumeToken::generate();
    let at = Instant::now();
    let mut ended = EndedSessions::default();
    ended.on_session_end(KEY, token, at, Duration::ZERO);
    assert!(!ended.recognises(KEY, &token, at));
    assert_eq!(ended.len(), 0);
}

#[test]
fn expired_entries_are_dropped_on_the_next_end() {
    let at = Instant::now();
    let mut ended = ended(ResumeToken::generate(), at);
    ended.on_session_end(OTHER, ResumeToken::generate(), at + GRACE, GRACE);
    assert_eq!(ended.len(), 1, "an expired entry outlived its grace");
}

#[test]
fn an_ended_session_keeps_its_own_token_not_the_one_it_resumed_from() {
    let older = ResumeToken::generate();
    let issued = ResumeToken::generate();
    let held = HeldSessionResume::admitted(issued, Some(older));
    assert!(held.issued().is_some_and(|token| token.same_as(&issued)));
}

#[test]
fn another_device_of_the_account_is_not_recognised_by_its_token() {
    let token = ResumeToken::generate();
    let at = Instant::now();
    let ended = ended(token, at);
    assert!(!ended.recognises(SIBLING, &token, at));
}
