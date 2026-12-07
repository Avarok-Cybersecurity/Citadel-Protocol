//! Mail leaves a server's mailbox only once its recipient has confirmed the login that carried it
//! (take, then ack). A server that stops between the two hands the same mail over again, and so
//! does a session that ends before its confirmation. Driven through a real in-memory account
//! backend and the peer layer's own login path.

use super::tests::{backend, invitation, Manager};
use super::{mail_from, TakenMail};
use crate::proto::peer::peer_layer::{CitadelNodePeerLayer, MailboxTransfer, PeerSignal};
use citadel_io::time::Instant;
use citadel_io::tokio;

fn signals(taken: Option<TakenMail>) -> Vec<PeerSignal> {
    match taken {
        None => Vec::new(),
        Some(TakenMail {
            transfer: MailboxTransfer::Signals(signals),
            ..
        }) => signals,
    }
}

/// A fresh peer layer over `manager`'s backend: what a restarted server starts with.
fn restarted(manager: &Manager) -> CitadelNodePeerLayer<crate::prelude::StackedRatchet> {
    CitadelNodePeerLayer::new(manager.get_persistence_handler().clone())
}

#[tokio::test]
async fn mail_taken_but_never_acknowledged_is_delivered_again() {
    let (manager, target, sender, _) = backend().await;
    mail_from(
        manager.get_persistence_handler(),
        target,
        sender,
        invitation(sender, target),
    )
    .await
    .unwrap();

    // The login takes the mail; the server stops before the client confirms it.
    let first = restarted(&manager).register_peer(target).await.unwrap();
    assert_eq!(signals(first).len(), 1);

    let again = restarted(&manager).register_peer(target).await.unwrap();
    assert_eq!(signals(again).len(), 1, "unconfirmed mail was lost");
}

#[tokio::test]
async fn a_session_ending_before_its_ack_keeps_its_mail() {
    let (manager, target, sender, _) = backend().await;
    mail_from(
        manager.get_persistence_handler(),
        target,
        sender,
        invitation(sender, target),
    )
    .await
    .unwrap();

    let layer = restarted(&manager);
    let incarnation = Instant::now();
    layer.admit(target, citadel_user::device_cert::FIRST_DEVICE, incarnation);
    assert_eq!(signals(layer.register_peer(target).await.unwrap()).len(), 1);
    layer
        .on_session_shutdown(target, incarnation)
        .await
        .unwrap();
    layer.retire(target, incarnation);

    let again = restarted(&manager).register_peer(target).await.unwrap();
    assert_eq!(signals(again).len(), 1, "the session's end wiped its mail");
}

#[tokio::test]
async fn acknowledged_mail_is_gone_but_mail_held_after_the_take_stays() {
    let (manager, target, sender, other_sender) = backend().await;
    let pers = manager.get_persistence_handler();
    mail_from(pers, target, sender, invitation(sender, target))
        .await
        .unwrap();

    let layer = restarted(&manager);
    let taken = layer.register_peer(target).await.unwrap().expect("mail");
    // Held between the take and the confirmation: not part of what is confirmed.
    mail_from(pers, target, other_sender, invitation(other_sender, target))
        .await
        .unwrap();
    layer.acknowledge_mail(target, &taken.keys).await.unwrap();

    let next = signals(restarted(&manager).register_peer(target).await.unwrap());
    assert_eq!(
        format!("{next:?}"),
        format!("{:?}", vec![invitation(other_sender, target)])
    );
}
