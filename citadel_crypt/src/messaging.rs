use crate::misc::CryptError;
use crate::ordered_channel::OrderedChannel;
use crate::ratchets::ratchet_manager::{AttachedPayload, DefaultRatchetManager, RatchetMessage};
use crate::ratchets::Ratchet;
use citadel_io::tokio;
use citadel_types::prelude::SecrecyMode;
use futures::{SinkExt, Stream};
use serde::{Deserialize, Serialize};
use std::pin::Pin;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::mpsc::UnboundedReceiver;

mod perfect_queue;
#[cfg(test)]
mod perfect_queue_tests;
use perfect_queue::PerfectQueue;
pub use perfect_queue::QueueWindow;

/// A messenger intended for use by the citadel_proto package for two nodes to use
/// for messaging. It enforces the secrecy mode such that:
/// [*] True Perfect Forward Secrecy: A message can only be sent if a new key is
/// ready for use. This uses head-of-line blocking, placing any messages into the queue
/// until a rekey is complete. This is best for pure messaging applications.
/// [*] Best effort mode: Messages will attempt to use an unused key, but, will re-use the
/// same key in order to not block. This is best for high-throughput applications.
///
/// This pattern bypasses the kernel executor for direct writing and reading from the
/// underlying stream at the application-layer
pub struct RatchetManagerMessengerLayer<E: Send + Sync + 'static, R: Ratchet, P: AttachedPayload> {
    sink: RatchetManagerMessengerLayerTx<E, R, P>,
    stream: RatchetManagerMessengerLayerRx<E, R, P>,
}

pub struct RatchetManagerMessengerLayerTx<E: Send + Sync + 'static, R: Ratchet, P: AttachedPayload>
{
    manager: DefaultRatchetManager<E, R, MessengerLayerOrderedMessage<P>>,
    is_active: Arc<AtomicBool>,
    secrecy_mode: SecrecyMode,
    enqueued_messages: Arc<PerfectQueue<P>>,
    message_id: u64,
}

pub struct RatchetManagerMessengerLayerRx<E: Send + Sync + 'static, R: Ratchet, P: AttachedPayload>
{
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) manager: DefaultRatchetManager<E, R, MessengerLayerOrderedMessage<P>>,
    rx: UnboundedReceiver<P>,
    is_active: Arc<AtomicBool>,
}

const ORDERING: std::sync::atomic::Ordering = std::sync::atomic::Ordering::Relaxed;

impl<E, R, P> RatchetManagerMessengerLayer<E, R, P>
where
    E: Send + Sync + 'static,
    R: Ratchet,
    P: AttachedPayload,
{
    pub fn new(
        manager: DefaultRatchetManager<E, R, MessengerLayerOrderedMessage<P>>,
        secrecy_mode: SecrecyMode,
        rekey_finished_tx: Option<tokio::sync::mpsc::UnboundedSender<R>>,
        is_active: Arc<AtomicBool>,
        on_unsent: tokio::sync::mpsc::UnboundedSender<P>,
        perfect_queue_window: QueueWindow<P>,
    ) -> Self {
        // The rx below will receive all messages that get sent via the ratchet manager layer
        // Some messages will "catch a ride" alongside a re-keying packet, others will be
        // standalone. This is not Pandora.
        let mut payload_rx = manager
            .take_payload_rx()
            .expect("Cannot pass a RatchetManager that has no payload receiver!");
        let mut on_rekey_finish_listener = manager
            .take_on_rekey_finished_event_listener()
            .expect("Cannot pass a RatchetManager that has no on_rekey listener!");
        let manager_clone = manager.clone();
        let is_active_bg = is_active.clone();
        let cid = manager.session_crypto_state.cid();
        let enqueued_messages = Arc::new(PerfectQueue::new(perfect_queue_window));
        let enqueued_messages_clone = enqueued_messages.clone();

        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();

        let manager_for_shutdown = manager_clone.clone();
        let manager_for_halt = manager_clone.clone();
        let background_task = async move {
            // Each time a rekey finishes, we should check the local queue for any enqueued messages
            // to poll and send
            let enqueued_messages_rekey = enqueued_messages_clone.clone();
            let rekey_task = async move {
                while let Some(rekey_result) = on_rekey_finish_listener.recv().await {
                    // rekey_result is Option<R>:
                    // - Some(ratchet): successful rekey, forward to listener
                    // - None: failed rekey (non-fatal error), just retry draining queue
                    if let Some(next_ratchet) = rekey_result {
                        if let Some(notify_on_finish_tx) = rekey_finished_tx.as_ref() {
                            if let Err(err) = notify_on_finish_tx.send(next_ratchet) {
                                log::warn!(target: "citadel", "Failed to notify on rekey finish: {err}");
                            }
                        }
                    } else {
                        log::trace!(target: "citadel", "RatchetManagerMessengerLayer (client: {cid}, mode: {secrecy_mode:?}): rekey failed, retrying queued messages");
                    }

                    // Process all queued messages, not just one
                    loop {
                        let mut lock = enqueued_messages_rekey.entries.lock().await;
                        let queue_size = lock.len();
                        log::trace!(target: "citadel", "RatchetManagerMessengerLayer (client: {cid}, mode: {secrecy_mode:?}): re-key finished. Queue size: {}", queue_size);

                        if let Some(next_item) = lock.pop_front() {
                            // Release lock before async operation
                            drop(lock);

                            let mut retained = Some(next_item);
                            match manager_clone
                                .trigger_rekey_retaining_payload(&mut retained, false)
                                .await
                            {
                                Ok(Some(message_not_sent)) => {
                                    log::trace!(target: "citadel", "RatchetManagerMessengerLayer (client: {cid}, mode: {secrecy_mode:?}): NOT READY. Re-enqueueing message");
                                    let mut lock = enqueued_messages_rekey.entries.lock().await;
                                    lock.push_front(message_not_sent);
                                    break; // Wait for next rekey
                                }

                                Ok(None) => {
                                    // Successfully sent, continue with next message
                                    enqueued_messages_rekey.released();
                                    log::trace!(target: "citadel", "RatchetManagerMessengerLayer (client: {cid}, mode: {secrecy_mode:?}): Message sent successfully");
                                }

                                Err(err) => {
                                    // The message keeps its place at the front: the ids after it
                                    // are already assigned, so sending them without it would
                                    // leave a gap the peer's ordered channel never fills.
                                    let mut lock = enqueued_messages_rekey.entries.lock().await;
                                    if let Some(item) = retained {
                                        lock.push_front(item);
                                    }
                                    if err.code() == citadel_io::ErrorCode::RekeyHalted {
                                        // No round starts on a halted manager, so nothing will
                                        // drain the queue: end here, which marks the messenger
                                        // inactive and fails every later send.
                                        log::error!(target: "citadel", "RatchetManagerMessengerLayer (client: {cid}, mode: {secrecy_mode:?}): rekeys halted with {} messages queued; the messenger stops", lock.len());
                                        return;
                                    }
                                    log::error!(target: "citadel", "RatchetManager failed to trigger rekey: {err:?}");
                                    break; // Wait for next rekey
                                }
                            }
                        } else {
                            break; // No more messages in queue
                        }
                    }
                }
            };

            let ordered_channel = OrderedChannel::new(tx);

            let ordered_receiver = async move {
                while let Some(message) = payload_rx.recv().await {
                    if let Err(err) =
                        ordered_channel.on_packet_received(message.id, message.message)
                    {
                        log::error!(target: "citadel", "RatchetManagerMessengerLayer (client: {cid}, mode: {secrecy_mode:?}): Failed to send message: {err:?}");
                        // Don't break - continue processing other messages
                    }
                }
            };

            tokio::select! {
                _ = rekey_task => {
                    log::debug!(target: "citadel", "RatchetManagerMessengerLayer (client: {cid}, mode: {secrecy_mode:?}): rekey task ended");
                }
                _ = ordered_receiver => {
                    log::debug!(target: "citadel", "RatchetManagerMessengerLayer (client: {cid}, mode: {secrecy_mode:?}): ordered receiver ended");
                }
                // The channels above are fed by senders inside the manager this task holds, so
                // they never close on their own: without this the task, and the toolset, sink
                // and keys it holds, outlive the connection for the life of the process. Once
                // the manager has halted, nothing will rekey, carry or deliver a message again.
                _ = manager_for_halt.until_halted() => {
                    log::debug!(target: "citadel", "RatchetManagerMessengerLayer (client: {cid}, mode: {secrecy_mode:?}): the rekey process halted");
                }
            }

            // Before shutting down, ensure all queued messages are processed
            if secrecy_mode == SecrecyMode::Perfect {
                let mut retries = 0;
                while retries < 10 {
                    let queue_size = enqueued_messages_clone.entries.lock().await.len();
                    if queue_size == 0 {
                        break;
                    }
                    log::debug!(target: "citadel", "RatchetManagerMessengerLayer (client: {cid}, mode: {secrecy_mode:?}): waiting for {queue_size} queued messages before shutdown");
                    citadel_io::time::sleep(Duration::from_millis(100)).await;
                    retries += 1;
                }
            }

            log::warn!(target: "citadel", "RatchetManagerMessengerLayer (client: {cid}, mode: {secrecy_mode:?}): background task ending");
            is_active_bg.store(false, ORDERING);
            // A queued message was accepted by a send: one that never left is handed back.
            let unsent = enqueued_messages_clone.entries.lock().await.close();
            enqueued_messages_clone.released();
            for unsent in unsent {
                let _ = on_unsent.send(unsent.message);
            }
            // Shutdown the ratchet manager after flushing
            let _ = manager_for_shutdown.shutdown();
        };

        drop(citadel_io::spawn(background_task));

        Self {
            sink: RatchetManagerMessengerLayerTx {
                manager: manager.clone(),
                is_active: is_active.clone(),
                secrecy_mode,
                enqueued_messages,
                message_id: 0,
            },
            stream: RatchetManagerMessengerLayerRx {
                rx,
                is_active,
                manager,
            },
        }
    }

    pub fn split(
        self,
    ) -> (
        RatchetManagerMessengerLayerTx<E, R, P>,
        RatchetManagerMessengerLayerRx<E, R, P>,
    ) {
        (self.sink, self.stream)
    }
}

#[derive(Serialize, Deserialize)]
pub struct MessengerLayerOrderedMessage<P> {
    id: u64,
    pub message: P,
}

impl<E, R, P> RatchetManagerMessengerLayerTx<E, R, P>
where
    E: Send + Sync + 'static,
    R: Ratchet,
    P: AttachedPayload,
{
    pub async fn send(&mut self, message: impl Into<P>) -> Result<(), CryptError> {
        if !self.is_active.load(ORDERING) {
            return Err(citadel_io::error!(
                citadel_io::ErrorCode::MessengerStreamDied
            ));
        }

        // The id is only reserved here; `self.message_id` advances once the message
        // has left or been queued. Advanced up front, a send that ends before that --
        // an error, or its future dropped at one of the awaits below (a caller's
        // timeout or select! firing during a stall) -- spent the id without the
        // message. The peer's OrderedChannel then waited for that id forever and
        // held back every later message. `&mut self` means no other send can take
        // the id meanwhile, so the next send reuses it and the sequence stays dense.
        let id = self.message_id;
        let message = MessengerLayerOrderedMessage {
            id,
            message: message.into(),
        };

        match self.secrecy_mode {
            SecrecyMode::BestEffort => {
                if let Some(message_not_sent) = self
                    .manager
                    .trigger_rekey_with_payload(Some(message), false)
                    .await?
                {
                    // Just send through channel
                    self.manager
                        .sender
                        .lock()
                        .await
                        .send(RatchetMessage::JustMessage(message_not_sent))
                        .await
                        .map_err(|_| {
                            citadel_io::error!(citadel_io::ErrorCode::RatchetManagerStreamDied)
                        })?;
                }
                // Either sent alone, or it rode the rekey it triggered
                self.message_id = id.wrapping_add(1);
                Ok(())
            }

            SecrecyMode::Perfect => {
                // In Perfect mode, each message requires its own rekey for perfect forward secrecy.
                // When a rekey is already in progress, queue the message to be sent later.
                // The background task drains the queue after each rekey completes.
                //
                // The queue lock is taken BEFORE the trigger and held until the message
                // is queued. Taken after, there was a gap: "not ready" came back, the
                // pending rekey concluded, the drainer consumed that notification, found
                // the queue empty and went back to waiting -- and then this message was
                // queued with no rekey pending and nothing left to wake the drainer. It
                // left only when a later send started a rekey, and never if it was the
                // last. Holding the lock makes the drainer wait for the push. It cannot
                // deadlock: the drainer never holds this lock while it waits, and the
                // ratchet manager never takes it.
                //
                // A full queue makes the send wait, before it takes an id's slot, for the drainer
                // to send a message (`perfect_queue`): a sender gets no further ahead of its rekeys
                // than the window.
                let mut queue =
                    self.enqueued_messages.lock_with_room().await.map_err(|_| {
                        citadel_io::error!(citadel_io::ErrorCode::MessengerStreamDied)
                    })?;
                if let Some(message_not_sent) = self
                    .manager
                    .trigger_rekey_with_payload(Some(message), false)
                    .await?
                {
                    queue.push_back(message_not_sent);
                }
                // Either sent with the rekey it triggered, or queued behind a pending one
                self.message_id = id.wrapping_add(1);
                Ok(())
            }
        }
    }
}

impl<E, R, P> Stream for RatchetManagerMessengerLayerRx<E, R, P>
where
    E: Send + Sync + 'static,
    R: Ratchet,
    P: AttachedPayload,
{
    type Item = P;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if !this.is_active.load(ORDERING) {
            return Poll::Ready(None);
        }

        this.rx.poll_recv(cx)
    }
}

impl<E, R, P> Drop for RatchetManagerMessengerLayerTx<E, R, P>
where
    E: Send + Sync + 'static,
    R: Ratchet,
    P: AttachedPayload,
{
    fn drop(&mut self) {
        // Only mark inactive, let background task finish naturally
        self.is_active.store(false, ORDERING);
        // Don't call shutdown() immediately - let queued messages flush
    }
}

impl<E, R, P> Drop for RatchetManagerMessengerLayerRx<E, R, P>
where
    E: Send + Sync + 'static,
    R: Ratchet,
    P: AttachedPayload,
{
    fn drop(&mut self) {
        // Only mark inactive, let background task finish naturally
        self.is_active.store(false, ORDERING);
        // Don't call shutdown() immediately - let queued messages flush
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{atomic::AtomicBool, Arc};

    use citadel_io::tokio;
    use citadel_io::tokio_stream::StreamExt;
    use citadel_types::crypto::SecrecyMode;

    pub use crate::ratchets::ratchet_manager::tests::*;
    use crate::ratchets::ratchet_manager::AttachedPayload;

    use super::{
        RatchetManagerMessengerLayer, RatchetManagerMessengerLayerRx,
        RatchetManagerMessengerLayerTx,
    };

    pub type TestRatchetManagerMessenger<R, P> =
        RatchetManagerMessengerLayer<futures::channel::mpsc::SendError, R, P>;
    pub type TestRatchetManagerMessengerRx<R, P> =
        RatchetManagerMessengerLayerRx<futures::channel::mpsc::SendError, R, P>;
    pub type TestRatchetManagerMessengerTx<R, P> =
        RatchetManagerMessengerLayerTx<futures::channel::mpsc::SendError, R, P>;

    /// Room for eight queued messages, whatever they carry: small enough that the contentious
    /// Perfect-mode tests, which send 100 before reading any, wait on it, so they exercise the
    /// wait alongside ordering under contention.
    fn test_window<P>() -> super::QueueWindow<P> {
        super::QueueWindow {
            bytes: 8 * size_of::<super::MessengerLayerOrderedMessage<P>>(),
            weight: |_| 0,
        }
    }

    fn create_messengers<R, P>(
        secrecy_mode: SecrecyMode,
    ) -> (
        TestRatchetManagerMessenger<R, P>,
        TestRatchetManagerMessenger<R, P>,
    )
    where
        R: Ratchet,
        P: AttachedPayload,
    {
        let (alice_manager, bob_manager) = create_ratchet_managers();

        let alice_messenger = RatchetManagerMessengerLayer::new(
            alice_manager,
            secrecy_mode,
            None,
            Arc::new(AtomicBool::new(true)),
            tokio::sync::mpsc::unbounded_channel().0,
            test_window(),
        );

        let bob_messenger = RatchetManagerMessengerLayer::new(
            bob_manager,
            secrecy_mode,
            None,
            Arc::new(AtomicBool::new(true)),
            tokio::sync::mpsc::unbounded_channel().0,
            test_window(),
        );

        (alice_messenger, bob_messenger)
    }

    /// Both nodes send a message, then receive a message. Determinate order
    async fn run_messenger_one_round_one_at_a_time<
        R: Ratchet,
        P: AttachedPayload + Clone + std::fmt::Debug + Eq,
    >(
        alice_messenger_tx: &mut TestRatchetManagerMessengerTx<R, P>,
        alice_messenger_rx: &mut TestRatchetManagerMessengerRx<R, P>,
        bob_messenger_tx: &mut TestRatchetManagerMessengerTx<R, P>,
        bob_messenger_rx: &mut TestRatchetManagerMessengerRx<R, P>,
        payload: P,
    ) {
        alice_messenger_tx.send(payload.clone()).await.unwrap();
        bob_messenger_tx.send(payload.clone()).await.unwrap();
        let alice_message_from_bob = alice_messenger_rx
            .next()
            .await
            .expect("Alice stream ended prematurely");
        let bob_message_from_alice = bob_messenger_rx
            .next()
            .await
            .expect("Bob stream ended prematurely");
        assert_eq!(alice_message_from_bob, payload.clone());
        assert_eq!(bob_message_from_alice, payload);
    }

    /// Both nodes send a message, then receive a message. As opposed to above, the nodes sending/receiving messages happens
    /// in parallel to give indeterminate ordering
    async fn run_messenger_round_racy<
        R: Ratchet,
        P: AttachedPayload + From<u64> + std::fmt::Debug + Eq + Clone,
    >(
        alice_messenger_tx: TestRatchetManagerMessengerTx<R, P>,
        alice_messenger_rx: TestRatchetManagerMessengerRx<R, P>,
        bob_messenger_tx: TestRatchetManagerMessengerTx<R, P>,
        bob_messenger_rx: TestRatchetManagerMessengerRx<R, P>,
        delay: Option<Duration>,
    ) {
        let (delay_alice, delay_bob) = generate_delay(delay);

        let send_task = |mut messenger_tx: TestRatchetManagerMessengerTx<R, P>,
                         mut messenger_rx: TestRatchetManagerMessengerRx<R, P>,
                         delay: Option<Duration>| async move {
            for x in 0..100u64 {
                if let Some(delay) = delay {
                    tokio::time::sleep(delay).await;
                }

                let payload = P::from(x);
                messenger_tx.send(payload.clone()).await.unwrap();

                let recv_payload = messenger_rx.next().await.expect("Stream ended prematurely");
                assert_eq!(recv_payload, payload);
            }
        };

        let alice_task = send_task(alice_messenger_tx, alice_messenger_rx, delay_alice);
        let bob_task = send_task(bob_messenger_tx, bob_messenger_rx, delay_bob);

        tokio::join!(alice_task, bob_task);
    }

    /// Both nodes send ALL messages as fast as possible, then receive ALL messages. This adds more indeterminate ordering
    /// than above
    async fn run_messenger_round_racy_contentious<
        R: Ratchet,
        P: AttachedPayload + From<u64> + std::fmt::Debug + Eq + Clone,
    >(
        alice_messenger_tx: TestRatchetManagerMessengerTx<R, P>,
        alice_messenger_rx: TestRatchetManagerMessengerRx<R, P>,
        bob_messenger_tx: TestRatchetManagerMessengerTx<R, P>,
        bob_messenger_rx: TestRatchetManagerMessengerRx<R, P>,
        delay: Option<Duration>,
    ) {
        let (delay_alice, delay_bob) = generate_delay(delay);

        let send_task = move |mut messenger_tx: TestRatchetManagerMessengerTx<R, P>,
                              mut messenger_rx: TestRatchetManagerMessengerRx<R, P>,
                              delay: Option<Duration>| async move {
            let cid = messenger_rx.manager.session_crypto_state.cid();
            for x in 0..100u64 {
                if let Some(delay) = delay {
                    tokio::time::sleep(delay).await;
                }

                let payload = P::from(x);
                messenger_tx.send(payload.clone()).await.unwrap();
            }

            for x in 0..100u64 {
                match messenger_rx.next().await {
                    Some(received) => {
                        let expected = P::from(x);
                        log::trace!(target: "citadel", "[Messenger {cid}] recv: {received:?} | {received:?} must be equal to expected {expected:?}");
                        assert_eq!(received, expected);
                    }
                    None => {
                        log::error!(target: "citadel", "[Messenger {cid}] Stream ended prematurely at message {x}/100");
                        panic!("Stream ended prematurely at message {x}/100");
                    }
                }
            }
        };

        let alice_task = send_task(alice_messenger_tx, alice_messenger_rx, delay_alice);
        let bob_task = send_task(bob_messenger_tx, bob_messenger_rx, delay_bob);

        tokio::join!(alice_task, bob_task);
    }

    fn generate_delay(delay: Option<Duration>) -> (Option<Duration>, Option<Duration>) {
        if let Some(delay) = delay {
            if rand::random::<u8>().is_multiple_of(2) {
                (Some(delay), None)
            } else {
                (None, Some(delay))
            }
        } else {
            (None, None)
        }
    }

    async fn messenger_racy<
        R: Ratchet,
        P: AttachedPayload + From<u64> + std::fmt::Debug + Eq + Clone,
    >(
        secrecy_mode: SecrecyMode,
        delay: Option<Duration>,
    ) {
        let (alice_manager, bob_manager) = create_messengers::<R, P>(secrecy_mode);
        let (alice_messenger_tx, alice_messenger_rx) = alice_manager.split();
        let (bob_messenger_tx, bob_messenger_rx) = bob_manager.split();

        run_messenger_round_racy::<R, P>(
            alice_messenger_tx,
            alice_messenger_rx,
            bob_messenger_tx,
            bob_messenger_rx,
            delay,
        )
        .await;
    }

    async fn messenger_racy_contentious<
        R: Ratchet,
        P: AttachedPayload + From<u64> + std::fmt::Debug + Eq + Clone,
    >(
        secrecy_mode: SecrecyMode,
        delay: Option<Duration>,
    ) {
        let (alice_manager, bob_manager) = create_messengers::<R, P>(secrecy_mode);
        let (alice_messenger_tx, alice_messenger_rx) = alice_manager.split();
        let (bob_messenger_tx, bob_messenger_rx) = bob_manager.split();

        run_messenger_round_racy_contentious::<R, P>(
            alice_messenger_tx,
            alice_messenger_rx,
            bob_messenger_tx,
            bob_messenger_rx,
            delay,
        )
        .await;
    }

    #[rstest]
    #[timeout(std::time::Duration::from_secs(180))]
    #[cfg_attr(not(target_family = "wasm"), tokio::test(flavor = "multi_thread"))]
    #[cfg_attr(target_family = "wasm", tokio::test(flavor = "current_thread"))]
    async fn test_messenger_racy(
        #[values(SecrecyMode::BestEffort, SecrecyMode::Perfect)] secrecy_mode: SecrecyMode,
    ) {
        citadel_logging::setup_log();
        messenger_racy::<StackedRatchet, u64>(secrecy_mode, None).await;
    }

    #[rstest]
    // 900s timeout for Perfect mode - queue draining can take time on CI
    #[timeout(std::time::Duration::from_secs(900))]
    #[cfg_attr(not(target_family = "wasm"), tokio::test(flavor = "multi_thread"))]
    #[cfg_attr(target_family = "wasm", tokio::test(flavor = "current_thread"))]
    async fn test_messenger_racy_with_random_start_lag(
        // Tests various levels of contention. ToggleGuard in ratchet_manager
        // ensures proper cleanup on error paths. sync_declared_version fix
        // ensures declared_next_version is reset on error, preventing queue starvation.
        #[values(0, 1, 10, 100)] min_delay: u64,
        #[values(SecrecyMode::BestEffort, SecrecyMode::Perfect)] secrecy_mode: SecrecyMode,
    ) {
        citadel_logging::setup_log();
        messenger_racy::<StackedRatchet, u64>(secrecy_mode, Some(Duration::from_millis(min_delay)))
            .await;
    }

    #[rstest]
    // 900s timeout - Perfect mode with contentious pattern can take 10+ seconds
    // per rekey on busy CI runners, and 200 messages = 200 rekeys
    #[timeout(std::time::Duration::from_secs(900))]
    #[cfg_attr(not(target_family = "wasm"), tokio::test(flavor = "multi_thread"))]
    #[cfg_attr(target_family = "wasm", tokio::test(flavor = "current_thread"))]
    async fn test_messenger_racy_contentious(
        #[values(SecrecyMode::BestEffort, SecrecyMode::Perfect)] secrecy_mode: SecrecyMode,
    ) {
        citadel_logging::setup_log();
        messenger_racy_contentious::<StackedRatchet, u64>(secrecy_mode, None).await;
    }

    #[rstest]
    // 900s timeout for Perfect mode - queue draining can take time on CI
    #[timeout(std::time::Duration::from_secs(900))]
    #[cfg_attr(not(target_family = "wasm"), tokio::test(flavor = "multi_thread"))]
    #[cfg_attr(target_family = "wasm", tokio::test(flavor = "current_thread"))]
    async fn test_messenger_racy_contentious_with_random_start_lag(
        // Tests various levels of contention. ToggleGuard in ratchet_manager
        // ensures proper cleanup on error paths. sync_declared_version fix
        // ensures declared_next_version is reset on error, preventing queue starvation.
        #[values(0, 1, 10, 100)] min_delay: u64,
        #[values(SecrecyMode::BestEffort, SecrecyMode::Perfect)] secrecy_mode: SecrecyMode,
    ) {
        citadel_logging::setup_log();
        messenger_racy_contentious::<StackedRatchet, u64>(
            secrecy_mode,
            Some(Duration::from_millis(min_delay)),
        )
        .await;
    }

    /// A send that never commits must not consume an ordered id.
    ///
    /// `send` allocates the message's id before its first await. If the send
    /// future is dropped at any await after that (a caller's `timeout` or
    /// `select!` firing during a scheduler stall is enough), the message is gone
    /// but its id is spent. The peer's OrderedChannel then waits for that id
    /// forever and buffers every later message behind it: the session's
    /// messaging stops without an error on either side.
    ///
    /// The queue lock is held here only to make the first await pend
    /// deterministically; it is the lock the drainer takes in normal operation.
    /// Paused clock: the timeout fires only once every task is idle, so it
    /// asserts "never delivered", not a latency.
    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_send_dropped_before_it_commits_does_not_stall_later_messages() {
        citadel_logging::setup_log();
        let (alice, bob) = create_messengers::<StackedRatchet, u64>(SecrecyMode::Perfect);
        let (mut alice_tx, _alice_rx) = alice.split();
        let (_bob_tx, mut bob_rx) = bob.split();

        {
            let queue = alice_tx.enqueued_messages.clone();
            let held = queue.entries.lock().await;
            let send = alice_tx.send(0u64);
            futures::pin_mut!(send);
            assert!(
                futures::poll!(send.as_mut()).is_pending(),
                "the send must be parked at an await for this test to cancel it"
            );
            drop(held);
        } // the send future is dropped here: message 0 is never sent

        for x in 1..=3u64 {
            alice_tx.send(x).await.unwrap();
        }

        let mut received = Vec::new();
        while received.len() < 3 {
            match citadel_io::time::timeout(Duration::from_secs(600), bob_rx.next()).await {
                Ok(Some(message)) => received.push(message),
                Ok(None) | Err(_) => break,
            }
        }

        assert_eq!(
            received,
            vec![1, 2, 3],
            "messages sent after a cancelled send were never delivered: the \
             cancelled send consumed an ordered id the receiver waits on forever"
        );
    }

    #[rstest]
    #[timeout(std::time::Duration::from_secs(180))]
    #[cfg_attr(not(target_family = "wasm"), tokio::test(flavor = "multi_thread"))]
    #[cfg_attr(target_family = "wasm", tokio::test(flavor = "current_thread"))]
    async fn test_messenger_one_at_a_time() {
        citadel_logging::setup_log();
        let (alice_manager, bob_manager) =
            create_messengers::<StackedRatchet, _>(SecrecyMode::BestEffort);
        let (mut alice_messenger_tx, mut alice_messenger_rx) = alice_manager.split();
        let (mut bob_messenger_tx, mut bob_messenger_rx) = bob_manager.split();
        const ROUNDS: usize = 100;

        for x in 0..ROUNDS {
            run_messenger_one_round_one_at_a_time::<StackedRatchet, u64>(
                &mut alice_messenger_tx,
                &mut alice_messenger_rx,
                &mut bob_messenger_tx,
                &mut bob_messenger_rx,
                x as u64,
            )
            .await;
        }
    }
}
