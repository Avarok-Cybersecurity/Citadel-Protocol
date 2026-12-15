//! A Perfect-mode sender gets no further ahead of its rekeys than its queue window: a send that
//! finds the queue full waits, the drainer's sends let it on, and the messenger's end fails it.
use super::{MessengerLayerOrderedMessage, QueueWindow, RatchetManagerMessengerLayer};
use crate::ratchets::ratchet_manager::tests::{
    create_ratchet_managers, setup_endpoint_containers, TestRatchetManager, TEST_PSKS,
};
use crate::ratchets::ratchet_manager::{RatchetManager, RatchetManagerSink, RatchetManagerStream};
use crate::ratchets::stacked::StackedRatchet;
use citadel_io::tokio;
use citadel_types::crypto::{EncryptionAlgorithm, KemAlgorithm, SecrecyMode, SecurityLevel};
use futures::StreamExt;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

type Messenger =
    RatchetManagerMessengerLayer<futures::channel::mpsc::SendError, StackedRatchet, u64>;

/// Room for this many queued messages: the payloads weigh nothing, so each costs its entry.
const QUEUED: usize = 4;

fn window() -> QueueWindow<u64> {
    QueueWindow {
        bytes: QUEUED * size_of::<MessengerLayerOrderedMessage<u64>>(),
        weight: |_| 0,
    }
}

/// Long enough for a send that would go through to have done so many times over; a send still
/// pending after it is waiting for room.
const PENDS_FOR: Duration = Duration::from_millis(500);

fn messenger(
    manager: TestRatchetManager<StackedRatchet, MessengerLayerOrderedMessage<u64>>,
) -> Messenger {
    RatchetManagerMessengerLayer::new(
        manager,
        SecrecyMode::Perfect,
        None,
        Arc::new(AtomicBool::new(true)),
        tokio::sync::mpsc::unbounded_channel().0,
        window(),
    )
}

/// A manager whose peer is there but answers nothing: the first send's rekey never concludes, so
/// every later message queues behind it.
fn silent_peer() -> (
    TestRatchetManager<StackedRatchet, MessengerLayerOrderedMessage<u64>>,
    futures::channel::mpsc::UnboundedReceiver<impl Sized>,
) {
    let (alice, _bob) = setup_endpoint_containers::<StackedRatchet>(
        SecurityLevel::Standard,
        EncryptionAlgorithm::AES_GCM_256,
        KemAlgorithm::MlKem768Fips203,
    );
    let (tx, unread) = futures::channel::mpsc::unbounded();
    let manager = RatchetManager::new(
        Box::new(tx) as Box<dyn RatchetManagerSink<_, Error = futures::channel::mpsc::SendError>>,
        Box::new(futures::stream::pending()) as Box<dyn RatchetManagerStream<_>>,
        alice,
        TEST_PSKS,
    );
    (manager, unread)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_send_waits_once_the_queue_is_full() {
    let (manager, _unread) = silent_peer();
    let (mut tx, _rx) = messenger(manager).split();
    // The first rides the rekey it starts; the next QUEUED fill the queue behind it.
    for x in 0..=QUEUED as u64 {
        tx.send(x).await.unwrap();
    }
    let queue = tx.enqueued_messages.clone();
    assert_eq!(queue.entries.lock().await.len(), QUEUED);

    let next = tokio::time::timeout(PENDS_FOR, tx.send(QUEUED as u64 + 1)).await;
    assert!(next.is_err(), "a send into a full queue went through");
    assert_eq!(
        queue.entries.lock().await.len(),
        QUEUED,
        "the queue grew past its window"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_waiting_send_fails_when_the_messenger_ends() {
    let (manager, _unread) = silent_peer();
    let handle = manager.clone();
    let (mut tx, _rx) = messenger(manager).split();
    for x in 0..=QUEUED as u64 {
        tx.send(x).await.unwrap();
    }
    let waiting = tokio::spawn(async move { tx.send(99u64).await });
    tokio::time::sleep(PENDS_FOR).await;
    assert!(!waiting.is_finished(), "the send did not wait for room");

    let _ = handle.shutdown();
    let ended = tokio::time::timeout(Duration::from_secs(10), waiting).await;
    assert!(
        matches!(ended, Ok(Ok(Err(_)))),
        "a send waiting for room outlived its messenger: {ended:?}"
    );
}

/// The drainer's sends make room: a sender far ahead of its rekeys still delivers every message,
/// in order, and its queue never holds more than the window.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_message_arrives_through_a_full_queue() {
    const MESSAGES: u64 = 60;
    let (alice, bob) =
        create_ratchet_managers::<StackedRatchet, MessengerLayerOrderedMessage<u64>>();
    let (mut tx, _alice_rx) = messenger(alice).split();
    let (_bob_tx, mut bob_rx) = messenger(bob).split();
    let queue = tx.enqueued_messages.clone();

    let sender = tokio::spawn(async move {
        let mut deepest = 0;
        for x in 0..MESSAGES {
            tx.send(x).await.unwrap();
            deepest = deepest.max(queue.entries.lock().await.len());
        }
        (tx, deepest)
    });
    let mut received = Vec::new();
    while received.len() < MESSAGES as usize {
        match tokio::time::timeout(Duration::from_secs(60), bob_rx.next()).await {
            Ok(Some(x)) => received.push(x),
            other => panic!(
                "delivery stopped after {} messages: {other:?}",
                received.len()
            ),
        }
    }
    let (_tx, deepest) = sender.await.unwrap();
    assert_eq!(received, (0..MESSAGES).collect::<Vec<_>>());
    assert!(
        deepest <= QUEUED,
        "the queue held {deepest} messages, past its window of {QUEUED}"
    );
    assert!(
        deepest == QUEUED,
        "the sender never filled the queue, so nothing waited (deepest {deepest})"
    );
}
