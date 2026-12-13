//! A device withdraws only itself, and only a device that signs in with its own key.

use super::tests::{claim, ek, issued, ratchet, Roster};
use crate::device_cert::{DeviceId, FIRST_DEVICE};
use citadel_io::ErrorCode;

const NOW: u64 = 1_000_000;

/// The account's first device plus enrolled devices 2 and 3.
fn three_devices() -> Roster {
    let mut roster = Roster::default();
    for n in [2, 3] {
        let grant = issued(&mut roster, n);
        let _ = roster
            .enrol(&claim(n, &grant), ek(n), ratchet(), NOW)
            .unwrap();
    }
    roster
}

fn ids(roster: &Roster) -> Vec<DeviceId> {
    roster.list().iter().map(|d| d.device_id).collect()
}

fn refused(result: Result<(), crate::misc::AccountError>) {
    assert_eq!(result.unwrap_err().code, ErrorCode::DeviceWithdrawRefused);
}

/// Control: drop the `remove` in `withdraw` → device 2 is still listed.
#[test]
fn an_enrolled_device_withdraws_and_the_others_stay() {
    let mut roster = three_devices();
    roster.withdraw(&[2; 16]).unwrap();
    assert_eq!(ids(&roster), vec![FIRST_DEVICE, [3; 16]]);
    assert!(roster.device(&[2; 16]).is_none());
    assert!(roster.revocations().is_none(), "nothing is published");
}

/// Control: drop the `sign_in_ek` check in `withdraw` → device 1 leaves.
#[test]
fn the_first_device_cannot_withdraw() {
    let mut roster = three_devices();
    refused(roster.withdraw(&FIRST_DEVICE));
    assert_eq!(ids(&roster), vec![FIRST_DEVICE, [2; 16], [3; 16]]);
}

/// Control: drop the `sign_in_ek` check in `withdraw` → device 2, made to sign in with the
/// account's factors, leaves.
#[test]
fn a_device_that_signs_in_with_the_accounts_factors_cannot_withdraw() {
    let mut roster = three_devices();
    roster.devices.as_mut().unwrap()[1].sign_in_ek = None;
    refused(roster.withdraw(&[2; 16]));
    assert_eq!(ids(&roster).len(), 3);
}

#[test]
fn a_device_not_enrolled_cannot_withdraw() {
    refused(Roster::default().withdraw(&[2; 16]));
    let mut roster = three_devices();
    refused(roster.withdraw(&[9; 16]));
    roster.withdraw(&[2; 16]).unwrap();
    refused(roster.withdraw(&[2; 16]));
}
