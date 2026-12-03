//! A delivery repeated after a lost confirmation reaches the application once; new mail in the
//! same login, and another account's mail, still do.

use super::*;
use crate::proto::peer::mailbox::tests::invitation;

fn shown(signals: &[PeerSignal]) -> String {
    format!("{signals:?}")
}

#[test]
fn a_repeated_delivery_reaches_the_application_once() {
    let mut delivered = MailDelivered::default();
    let first = vec![invitation(1, 9)];
    assert_eq!(
        shown(&delivered.first_time(9, first.clone())),
        shown(&first)
    );

    // The confirmation was lost: the next login carries it again, with new mail.
    let again = vec![invitation(1, 9), invitation(2, 9)];
    assert_eq!(
        shown(&delivered.first_time(9, again)),
        shown(&[invitation(2, 9)])
    );
}

#[test]
fn a_signal_repeated_within_one_delivery_is_not_dropped() {
    let mut delivered = MailDelivered::default();
    let _ = delivered.first_time(9, vec![invitation(1, 9)]);
    let next = vec![invitation(1, 9), invitation(1, 9)];
    assert_eq!(delivered.first_time(9, next).len(), 1);
}

#[test]
fn another_accounts_delivery_is_its_own() {
    let mut delivered = MailDelivered::default();
    let _ = delivered.first_time(9, vec![invitation(1, 9)]);
    assert_eq!(delivered.first_time(8, vec![invitation(1, 9)]).len(), 1);
}
