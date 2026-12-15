//! A messenger's background task ends with its connection, and releases the keys it held.
//!
//! The task waits on channels fed by senders inside the ratchet manager it holds, so those
//! channels never close on their own: the task has to see the manager halt. The bare-manager
//! case is the control: it shows the measurement can see a release at all.

use citadel_crypt::endpoint_crypto_container::{EndpointRatchetConstructor, PeerSessionCrypto};
use citadel_crypt::messaging::{
    MessengerLayerOrderedMessage, QueueWindow, RatchetManagerMessengerLayer,
};
use citadel_crypt::ratchets::ratchet_manager::{
    RatchetManager, RatchetManagerSink, RatchetManagerStream,
};
use citadel_crypt::ratchets::stacked::StackedRatchet;
use citadel_crypt::ratchets::Ratchet;
use citadel_crypt::toolset::Toolset;
use citadel_io::tokio;
use citadel_pqcrypto::constructor_opts::ConstructorOpts;
use citadel_types::crypto::{EncryptionAlgorithm, KemAlgorithm, SecrecyMode, SecurityLevel};
use futures::channel::mpsc::{unbounded, SendError};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Weak};
use std::time::Duration;

type R = StackedRatchet;
type P = MessengerLayerOrderedMessage<String>;
type Mgr = RatchetManager<
    Box<dyn RatchetManagerSink<P, Error = SendError>>,
    Box<dyn RatchetManagerStream<P>>,
    R,
    P,
>;
const PSKS: &[&[u8]] = &[b"psk"];

/// The rekey process stays up until it has seen 2 s without an inbound packet, checking every
/// 500 ms, so a released toolset is gone about 3 s after shutdown. The bound is several times
/// that, and far below the process lifetime a held toolset lasts.
const RELEASED_WITHIN: Duration = Duration::from_secs(10);

/// These tests send at most two messages: a window with room for many never makes one wait.
fn window() -> QueueWindow<String> {
    QueueWindow {
        bytes: 1024 * 1024,
        weight: String::len,
    }
}

/// Two connected managers, plus a `Weak` to each side's toolset.
fn managers() -> (Mgr, Mgr, Vec<Weak<impl Sized>>) {
    let (ca, cb, weaks) = cryptos();
    let (tx_a, rx_b) = unbounded();
    let (tx_b, rx_a) = unbounded();
    let ma: Mgr = RatchetManager::new(Box::new(tx_a), Box::new(rx_a), ca, PSKS);
    let mb: Mgr = RatchetManager::new(Box::new(tx_b), Box::new(rx_b), cb, PSKS);
    (ma, mb, weaks)
}

/// Both sides' session crypto, plus a `Weak` to each side's toolset.
fn cryptos() -> (
    PeerSessionCrypto<R>,
    PeerSessionCrypto<R>,
    Vec<Weak<impl Sized>>,
) {
    let opts = ConstructorOpts::new_vec_init(
        EncryptionAlgorithm::AES_GCM_256 + KemAlgorithm::MlKem768Fips203,
        SecurityLevel::Standard,
    );
    let mut a = <R as Ratchet>::Constructor::new_alice(opts.clone(), 10, 0).unwrap();
    let mut b =
        <R as Ratchet>::Constructor::new_bob(20, opts, a.stage0_alice().unwrap(), PSKS).unwrap();
    a.stage1_alice(b.stage0_bob().unwrap(), PSKS).unwrap();
    let ca = PeerSessionCrypto::new(Toolset::new(10, a.finish().unwrap()), true);
    let cb = PeerSessionCrypto::new(Toolset::new(20, b.finish().unwrap()), false);
    let weaks = vec![Arc::downgrade(ca.toolset()), Arc::downgrade(cb.toolset())];
    (ca, cb, weaks)
}

/// Waits until no toolset can be upgraded, failing at the deadline.
async fn assert_released<T>(weaks: &[Weak<T>]) {
    let released = tokio::time::timeout(RELEASED_WITHIN, async {
        while weaks.iter().any(|weak| weak.upgrade().is_some()) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    let counts: Vec<usize> = weaks.iter().map(Weak::strong_count).collect();
    assert!(
        released.is_ok(),
        "a toolset is still held {RELEASED_WITHIN:?} after teardown (strong counts {counts:?})"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shut_down_manager_releases_its_toolset() {
    let (ma, mb, weaks) = managers();
    let _ = ma.shutdown();
    let _ = mb.shutdown();
    drop((ma, mb));
    assert_released(&weaks).await;
}

async fn messenger_teardown(secrecy_mode: SecrecyMode) {
    let (ma, mb, weaks) = managers();
    let (ka, kb) = (ma.clone(), mb.clone());
    let messenger = |manager: Mgr| {
        RatchetManagerMessengerLayer::new(
            manager,
            secrecy_mode,
            None,
            Arc::new(AtomicBool::new(true)),
            tokio::sync::mpsc::unbounded_channel().0,
            window(),
        )
    };
    let (la, lb) = (messenger(ma), messenger(mb));
    // The protocol's teardown: the connection shuts its manager down, then every handle goes.
    let _ = ka.shutdown();
    let _ = kb.shutdown();
    drop((ka, kb, la.split(), lb.split()));
    assert_released(&weaks).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_best_effort_messenger_releases_its_toolset() {
    messenger_teardown(SecrecyMode::BestEffort).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_perfect_messenger_releases_its_toolset() {
    messenger_teardown(SecrecyMode::Perfect).await;
}

/// A messenger the application still holds ends once its connection has: the halves then read
/// end of stream, and the background task is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_messenger_ends_with_its_connection() {
    use futures::StreamExt;
    let (ma, mb, _weaks) = managers();
    let (ka, kb) = (ma.clone(), mb.clone());
    let (_tx_a, mut rx_a) = RatchetManagerMessengerLayer::new(
        ma,
        SecrecyMode::BestEffort,
        None,
        Arc::new(AtomicBool::new(true)),
        tokio::sync::mpsc::unbounded_channel().0,
        window(),
    )
    .split();
    let _b = RatchetManagerMessengerLayer::new(
        mb,
        SecrecyMode::BestEffort,
        None,
        Arc::new(AtomicBool::new(true)),
        tokio::sync::mpsc::unbounded_channel().0,
        window(),
    );
    let _ = ka.shutdown();
    let _ = kb.shutdown();
    let ended = tokio::time::timeout(RELEASED_WITHIN, rx_a.next()).await;
    assert!(
        matches!(ended, Ok(None)),
        "a held messenger still runs {RELEASED_WITHIN:?} after its connection ended"
    );
}

/// A Perfect-mode message queued behind a rekey the peer never answers was accepted by its send.
/// When the connection ends it is handed back to the messenger's owner, not dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_queued_at_teardown_is_handed_back() {
    // A peer that is there but answers nothing: the first send's rekey stays pending.
    let (ca, _cb, _weaks) = cryptos();
    let (tx_a, _unread) = unbounded();
    let (_silent, rx_a) = unbounded();
    let ma: Mgr = RatchetManager::new(Box::new(tx_a), Box::new(rx_a), ca, PSKS);
    let ka = ma.clone();
    let (unsent_tx, mut unsent) = tokio::sync::mpsc::unbounded_channel();
    let (mut tx, _rx) = RatchetManagerMessengerLayer::new(
        ma,
        SecrecyMode::Perfect,
        None,
        Arc::new(AtomicBool::new(true)),
        unsent_tx,
        window(),
    )
    .split();
    tx.send("rides the rekey".to_string()).await.unwrap();
    tx.send("queued behind it".to_string()).await.unwrap();
    let _ = ka.shutdown();
    let handed_back = tokio::time::timeout(RELEASED_WITHIN, unsent.recv()).await;
    assert_eq!(
        handed_back.expect("nothing was handed back").as_deref(),
        Some("queued behind it")
    );
}
