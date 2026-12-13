//! A sign-in window pairs without a certificate, its app is authenticated by both short codes,
//! and no step of a device's pairing accepts it (nor the reverse).

use super::*;
use crate::account_signing_key::AccountSigningKey;

const NOW: u64 = 1_800_000_000;
const APP: &str = "notes.example";

fn identity() -> AccountSigningKey {
    AccountSigningKey::from_seed([1; 32])
}

fn window() -> JoiningDevice {
    JoiningDevice::sign_in_window(APP.into(), NOW).unwrap()
}

fn read(code: PairingCode) -> PairingCode {
    PairingCode::from_bytes(&code.to_bytes()).unwrap()
}

fn answer(window: &JoiningDevice, app: &str) -> Result<ApproverPairing, PairingError> {
    let key = identity().public_key();
    let (code, offer) = (read(window.code()), window.offer().clone());
    ApproverPairing::begin_sign_in_window(
        &code,
        offer,
        app.into(),
        key,
        &mut UsedOffers::none(),
        NOW,
    )
}

/// Control: seal under the device grant's associated data in `sign_in_window::seal` → the
/// window's grant does not open.
#[test]
fn a_sign_in_window_pairs_and_its_grant_carries_no_certificate() {
    let new = window();
    let approver = answer(&new, APP).unwrap();
    let approver_offer_id = approver.offer().device_id;
    assert_eq!(approver.sign_in_window(), Some(APP));
    let heard = new.receive_hello(approver.hello()).unwrap();
    assert_eq!(heard.short_code(), approver.short_code());
    let grant = approver
        .confirm()
        .seal_sign_in_window(b"account".to_vec())
        .unwrap();
    let joined = heard.confirm().open_sign_in_window(&grant).unwrap();
    assert_eq!(joined.account, b"account");
    assert_eq!(joined.device_id, approver_offer_id);
}

/// Control: write `PAIRING_CODE_VERSION` for a sign-in window in `PairingCode::to_bytes` → an
/// approver that reads only version 1 would answer it.
#[test]
fn its_code_is_a_version_an_older_approver_refuses() {
    let bytes = window().code().to_bytes();
    assert_eq!(bytes[0], SIGN_IN_WINDOW_CODE_VERSION);
    assert_ne!(bytes[0], PAIRING_CODE_VERSION);
}

/// Controls: drop the app from `committed_digest` → another app is answered; drop the kind
/// check in `ApproverPairing::answer` → the device path answers the window's code.
#[test]
fn the_app_is_committed_and_the_window_is_never_answered_as_a_device() {
    let new = window();
    assert_eq!(
        answer(&new, "notes.exampl3").err(),
        Some(PairingError::OfferMismatch)
    );
    let key = identity().public_key();
    let as_device = ApproverPairing::begin(
        &read(new.code()),
        new.offer().clone(),
        key.clone(),
        &mut UsedOffers::none(),
        NOW,
    );
    assert_eq!(as_device.err(), Some(PairingError::WrongKind));
    // Relabelled as a version-1 code, the commitment no longer matches the bare offer.
    let relabelled = PairingCode {
        sign_in_window: false,
        ..new.code()
    };
    let stripped = ApproverPairing::begin(
        &relabelled,
        new.offer().clone(),
        key,
        &mut UsedOffers::none(),
        NOW,
    );
    assert_eq!(stripped.err(), Some(PairingError::OfferMismatch));
}

/// Controls: drop the kind check in `seal` → a window gets a certificate; in `open` → a window
/// reads a device's grant.
#[test]
fn no_device_step_accepts_a_window_nor_the_reverse() {
    let new = window();
    let approver = answer(&new, APP).unwrap();
    let certified = approver.confirm().seal(&identity(), 0, None, vec![], NOW);
    assert_eq!(certified.err(), Some(PairingError::WrongKind));

    let new = window();
    let approver = answer(&new, APP).unwrap();
    let heard = new.receive_hello(approver.hello()).unwrap();
    let grant = approver.confirm().seal_sign_in_window(vec![]).unwrap();
    assert_eq!(
        heard.confirm().open(&grant).err(),
        Some(PairingError::WrongKind)
    );

    let device = JoiningDevice::new(AccountSigningKey::from_seed([2; 32]), None, NOW).unwrap();
    let key = identity().public_key();
    let approver = ApproverPairing::begin(
        &read(device.code()),
        device.offer().clone(),
        key,
        &mut UsedOffers::none(),
        NOW,
    )
    .unwrap();
    assert_eq!(approver.sign_in_window(), None);
    let heard = device.receive_hello(approver.hello()).unwrap();
    assert!(matches!(
        heard
            .confirm()
            .open_sign_in_window(&SealedGrant { ciphertext: vec![] }),
        Err(PairingError::WrongKind)
    ));
    assert_eq!(
        approver.confirm().seal_sign_in_window(vec![]).err(),
        Some(PairingError::WrongKind)
    );
}

#[test]
fn an_empty_long_or_control_app_name_is_refused() {
    for app in ["", "  ", &"a".repeat(MAX_SIGN_IN_APP_LEN + 1), "a\nb"] {
        assert!(
            JoiningDevice::sign_in_window(app.into(), NOW).is_err(),
            "{app:?}"
        );
    }
    assert!(answer(&window(), "").is_err());
}
