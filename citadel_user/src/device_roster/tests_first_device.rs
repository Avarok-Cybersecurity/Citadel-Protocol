//! Device #1 is always `FIRST_DEVICE`: the session that issues the first grant was admitted under
//! that name, and a live session's name cannot change.

use super::tests::{ratchet, request, Roster};
use crate::device_cert::FIRST_DEVICE;
use citadel_io::ErrorCode;

const NOW: u64 = 1_000_000;

#[test]
fn the_first_grant_names_device_one_first_device() {
    let mut roster = Roster::default();
    let _grant = roster
        .issue(ratchet(), (FIRST_DEVICE, "laptop".into()), request(2), NOW)
        .expect("issued");
    let ids: Vec<_> = roster.list().iter().map(|d| d.device_id).collect();
    assert_eq!(ids, vec![FIRST_DEVICE]);
}

#[test]
fn a_first_grant_naming_another_issuer_is_refused() {
    let mut roster = Roster::default();
    let refused = roster.issue(ratchet(), ([9; 16], "laptop".into()), request(2), NOW);
    assert_eq!(refused.unwrap_err().code, ErrorCode::DeviceEnrolmentRefused);
    assert!(
        roster.syn_candidates().is_none(),
        "the account still has one bundle"
    );
}

#[test]
fn no_device_may_enrol_as_first_device() {
    let mut roster = Roster::default();
    let mut asks = request(2);
    asks.device_id = FIRST_DEVICE;
    let refused = roster.issue(ratchet(), (FIRST_DEVICE, "laptop".into()), asks, NOW);
    assert_eq!(refused.unwrap_err().code, ErrorCode::DeviceEnrolmentRefused);
}
