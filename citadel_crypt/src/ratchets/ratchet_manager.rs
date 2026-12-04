//! Ratchet Manager - Secure Key Ratcheting Protocol Implementation
//!
//! This module implements a secure key ratcheting protocol manager that handles the
//! communication and state management between two peers (Alice and Bob) during key
//! updates and ratcheting operations.
//!
//! # Features
//! - Manages bidirectional communication for key ratcheting between peers
//! - Handles state synchronization during ratchet updates
//! - Supports Pre-Shared Keys (PSKs) for additional security
//! - Implements truncation of old ratchet states
//! - Provides safe access to underlying crypto container
//!
//! # Usage
//! The RatchetManager requires a Sink for sending messages, a Stream for receiving messages,
//! and a Ratchet implementation. It manages the full key ratcheting protocol between peers:
//!
//! ```rust,no_run
//! use citadel_crypt::endpoint_crypto_container::PeerSessionCrypto;
//! use citadel_crypt::ratchets::ratchet_manager::{RatchetManager, RatchetMessage, RatchetManagerSink, RatchetManagerStream};
//! use citadel_crypt::ratchets::Ratchet;
//!
//! async fn example<S, I, R>(
//!     sender: S,
//!     receiver: I,
//!     container: PeerSessionCrypto<R>,
//!     psks: &[Vec<u8>]
//! ) -> Result<(), Box<dyn std::error::Error>>
//! where
//!     S: RatchetManagerSink<RatchetMessage<()>>,
//!     I: RatchetManagerStream<RatchetMessage<()>>,
//!     R: Ratchet,
//! {
//!     let mut manager = RatchetManager::new(sender, receiver, container, psks);
//!     // Trigger a ratchet update, waiting for conclusion by passing "true"
//!     manager.trigger_rekey(true).await?;
//!     // Trigger a ratchet update, NOT waiting for conclusion by passing "false"
//!     manager.trigger_rekey(false).await?;
//!     Ok(())
//! }
//! ```
//!
//! # Important Notes
//! - The ratcheting protocol is asynchronous and requires both peers to complete their respective roles
//! - The protocol ensures forward secrecy through regular key updates
//! - Truncation of old ratchet states helps manage memory usage while maintaining security
//!
//! # Related Components
//! - [`PeerSessionCrypto`]: The underlying crypto container managed by this component
//! - [`Ratchet`]: The trait defining the ratcheting behavior
//! - [`EndpointRatchetConstructor`]: Handles the construction of new ratchet states
//!

use crate::endpoint_crypto_container::{
    EndpointRatchetConstructor, KemTransferStatus, PeerSessionCrypto,
};
use crate::misc::CryptError;
use crate::prelude::Toolset;
use crate::ratchets::key_epoch::{EpochLedger, KeyEpochTag};
use crate::ratchets::Ratchet;
use crate::sync_toggle::ToggleGuard;
use atomic::Atomic;
use bytemuck::NoUninit;
use citadel_io::time::{Duration, UNIX_EPOCH};
use citadel_io::tokio::sync::Mutex as TokioMutex;
use citadel_io::tokio_stream::Stream;
use citadel_io::{tokio, Mutex};
use citadel_negotiation::Epoch;
use futures::{Sink, SinkExt, StreamExt};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt::Debug;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

pub struct RatchetManager<S, I, R, P: AttachedPayload = ()>
where
    R: Ratchet,
{
    pub(crate) sender: Arc<TokioMutex<S>>,
    receiver: Arc<Mutex<Option<I>>>,
    pub(crate) session_crypto_state: PeerSessionCrypto<R>,
    attached_payload_tx: UnboundedSender<P>,
    attached_payload_rx: Arc<Mutex<Option<UnboundedReceiver<P>>>>,
    rekey_done_notifier: Arc<Mutex<Option<UnboundedReceiver<Option<R>>>>>,
    /// Sender to notify messenger layer when rekey state changes (success/failure/early-return).
    /// Used to prevent deadlock when trigger_rekey returns early due to "version already advanced".
    rekey_done_notifier_tx: UnboundedSender<Option<R>>,
    last_received_message: Arc<AtomicU64>,
    cid: u64,
    psks: Arc<Vec<Zeroizing<Vec<u8>>>>,
    role: Arc<Atomic<RekeyRole>>,
    constructors: Arc<Mutex<HashMap<u32, R::Constructor>>>,
    is_initiator: bool,
    state: Arc<Atomic<RekeyState>>,
    local_listener: LocalListener<R>,
    shutdown_tx: Arc<Mutex<Option<tokio::sync::oneshot::Sender<()>>>>,
    /// Semaphore to serialize trigger_rekey calls (only 1 permit)
    rekey_trigger_semaphore: Arc<Semaphore>,
    /// Timestamp (seconds since UNIX_EPOCH) when declared_version was last incremented.
    /// Used to detect stale declared_version that blocks new rekeys.
    declared_version_set_at: Arc<AtomicU64>,
    /// Negotiated key epochs: steered rounds, the versions they built, the Bob-side gate.
    epochs: Arc<EpochLedger>,
    /// Woken once the rekey process has ended for good (`state` reads `Halted`).
    halted: Arc<tokio::sync::Notify>,
    /// Rounds that failed and were reset on this end (`abandoned_rounds`).
    abandoned_rounds: Arc<AtomicU64>,
}

/// What one trigger did: the payload it did not send, and the version a round it sent builds on.
struct Triggered<P> {
    unsent: Option<P>,
    sent_from: Option<u32>,
}

impl<P> Triggered<P> {
    fn unsent(payload: Option<P>) -> Self {
        Self {
            unsent: payload,
            sent_from: None,
        }
    }

    fn sent(from: u32) -> Self {
        Self {
            unsent: None,
            sent_from: Some(from),
        }
    }
}

pub(crate) type LocalListener<R> = Arc<Mutex<Option<citadel_io::tokio::sync::oneshot::Sender<R>>>>;

/// A trigger's claim on a rekey whose AliceToBob has not been sent: the
/// `update_in_progress` toggle, the declared version, the stored constructor
/// and the local listener. Nothing has reached the peer, so no round will ever
/// conclude and release them; dropped before [`Self::sent`] -- a cancelled
/// await, an error return, a stale-version retry -- it releases them itself.
struct UnsentRekeyClaim<'a, S, I, R: Ratchet, P: AttachedPayload> {
    manager: &'a RatchetManager<S, I, R, P>,
    next_version: u32,
    armed: bool,
}

impl<'a, S, I, R: Ratchet, P: AttachedPayload> UnsentRekeyClaim<'a, S, I, R, P> {
    fn new(manager: &'a RatchetManager<S, I, R, P>, next_version: u32) -> Self {
        Self {
            manager,
            next_version,
            armed: true,
        }
    }

    /// The AliceToBob is out: the round now owns the claim.
    fn sent(mut self) {
        self.armed = false;
    }
}

impl<S, I, R: Ratchet, P: AttachedPayload> Drop for UnsentRekeyClaim<'_, S, I, R, P> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let manager = self.manager;
        manager.session_crypto_state.sync_declared_version();
        let _ = manager.constructors.lock().remove(&self.next_version);
        let _ = manager.local_listener.lock().take();
        manager.session_crypto_state.update_in_progress.toggle_off();
    }
}

impl<S, I, R: Ratchet, P: AttachedPayload> Clone for RatchetManager<S, I, R, P> {
    fn clone(&self) -> Self {
        Self {
            sender: self.sender.clone(),
            receiver: self.receiver.clone(),
            session_crypto_state: self.session_crypto_state.clone(),
            cid: self.cid,
            psks: self.psks.clone(),
            role: self.role.clone(),
            attached_payload_tx: self.attached_payload_tx.clone(),
            attached_payload_rx: self.attached_payload_rx.clone(),
            rekey_done_notifier: self.rekey_done_notifier.clone(),
            rekey_done_notifier_tx: self.rekey_done_notifier_tx.clone(),
            constructors: self.constructors.clone(),
            is_initiator: self.is_initiator,
            last_received_message: self.last_received_message.clone(),
            state: self.state.clone(),
            local_listener: self.local_listener.clone(),
            shutdown_tx: self.shutdown_tx.clone(),
            rekey_trigger_semaphore: self.rekey_trigger_semaphore.clone(),
            declared_version_set_at: self.declared_version_set_at.clone(),
            epochs: self.epochs.clone(),
            halted: self.halted.clone(),
            abandoned_rounds: self.abandoned_rounds.clone(),
        }
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq, NoUninit)]
#[repr(u8)]
pub enum RekeyState {
    Running,
    Halted,
    Idle,
}

#[derive(Debug, Copy, Clone, Eq, PartialEq, NoUninit, Serialize, Deserialize)]
#[repr(u8)]
pub enum RekeyRole {
    Idle,
    Leader,
    Loser,
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
enum RoleTransition {
    IdleToLeader,
    IdleToLoser,
    LeaderToIdle,
    LoserToIdle,
    Invalid,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RekeyMetadata {
    current_version: u32,
    next_version: u32,
}

#[derive(Serialize, Deserialize)]
pub enum RatchetMessage<P> {
    AliceToBob {
        payload: Vec<u8>,
        earliest_ratchet_version: u32,
        latest_ratchet_version: u32,
        attached_payload: Option<P>,
        metadata: RekeyMetadata,
    },
    BobToAlice(Vec<u8>, RekeyRole, RekeyMetadata),
    Truncate(u32),
    LeaderCanFinish {
        version: u32,
    },
    LoserCanFinish,
    #[serde(bound = "")]
    JustMessage(P),
    /// An `AliceToBob` for a steered round that builds a negotiated key epoch (§5.1). Sent only
    /// to a peer that negotiates in band, so a peer predating it never receives one.
    EpochAliceToBob {
        payload: Vec<u8>,
        earliest_ratchet_version: u32,
        latest_ratchet_version: u32,
        metadata: RekeyMetadata,
        epoch: KeyEpochTag,
    },
    /// The receiver's answer to an `EpochAliceToBob` it did not agree to: the round is dropped.
    EpochRefused {
        metadata: RekeyMetadata,
        epoch: Epoch,
    },
}

impl<P> Debug for RatchetMessage<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RatchetMessage::AliceToBob { .. } => write!(f, "AliceToBob"),
            RatchetMessage::BobToAlice(_, role, _) => {
                write!(f, "BobToAlice(sender_role: {role:?})")
            }
            RatchetMessage::Truncate(_) => write!(f, "Truncate"),
            RatchetMessage::LeaderCanFinish { .. } => write!(f, "LeaderCanFinish"),
            RatchetMessage::LoserCanFinish => write!(f, "LoserCanFinish"),
            RatchetMessage::JustMessage(_) => write!(f, "JustMessage"),
            RatchetMessage::EpochAliceToBob { epoch, .. } => {
                write!(f, "EpochAliceToBob(epoch: {:?})", epoch.epoch)
            }
            RatchetMessage::EpochRefused { epoch, .. } => write!(f, "EpochRefused({epoch:?})"),
        }
    }
}

pub trait RatchetManagerSink<P: AttachedPayload>:
    Sink<RatchetMessage<P>> + Send + Sync + Unpin + 'static
{
}

impl<S, P: AttachedPayload> RatchetManagerSink<P> for S where
    S: Sink<RatchetMessage<P>> + Send + Sync + Unpin + 'static
{
}

pub trait RatchetManagerStream<P: AttachedPayload>:
    Stream<Item = RatchetMessage<P>> + Send + Sync + Unpin + 'static
{
}
impl<I, P: AttachedPayload> RatchetManagerStream<P> for I where
    I: Stream<Item = RatchetMessage<P>> + Send + Sync + Unpin + 'static
{
}

pub trait AttachedPayload: Send + Sync + 'static + Serialize + DeserializeOwned {}
impl<T: Send + Sync + 'static + Serialize + DeserializeOwned> AttachedPayload for T {}

pub type DefaultRatchetManager<E, R, P> = RatchetManager<
    Box<dyn RatchetManagerSink<P, Error = E>>,
    Box<dyn RatchetManagerStream<P>>,
    R,
    P,
>;

impl<S, I, R, P> RatchetManager<S, I, R, P>
where
    S: RatchetManagerSink<P>,
    I: RatchetManagerStream<P>,
    R: Ratchet,
    P: AttachedPayload,
{
    pub fn new<T: AsRef<[u8]>>(
        sender: S,
        receiver: I,
        container: PeerSessionCrypto<R>,
        psks: &[T],
    ) -> Self {
        let cid = container.cid();
        let is_initiator = container.local_is_initiator();
        let (attached_payload_tx, attached_payload_rx) = tokio::sync::mpsc::unbounded_channel();
        let (rekey_done_notifier_tx, rekey_done_notifier) = tokio::sync::mpsc::unbounded_channel();
        let rekey_done_notifier = Arc::new(Mutex::new(Some(rekey_done_notifier)));
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let this = Self {
            last_received_message: Arc::new(AtomicU64::new(
                UNIX_EPOCH.elapsed().unwrap_or_default().as_secs(),
            )),
            sender: Arc::new(TokioMutex::new(sender)),
            receiver: Arc::new(Mutex::new(Some(receiver))),
            session_crypto_state: container,
            cid,
            is_initiator,
            constructors: Arc::new(Mutex::new(HashMap::new())),
            attached_payload_tx,
            attached_payload_rx: Arc::new(Mutex::new(Some(attached_payload_rx))),
            rekey_done_notifier,
            rekey_done_notifier_tx: rekey_done_notifier_tx.clone(),
            psks: Arc::new(
                psks.iter()
                    .map(|psk| Zeroizing::new(psk.as_ref().to_vec()))
                    .collect(),
            ),
            role: Arc::new(Atomic::new(RekeyRole::Idle)),
            state: Arc::new(Atomic::new(RekeyState::Idle)),
            local_listener: Arc::new(Mutex::new(None)),
            shutdown_tx: Arc::new(Mutex::new(Some(shutdown_tx))),
            rekey_trigger_semaphore: Arc::new(Semaphore::new(1)),
            declared_version_set_at: Arc::new(AtomicU64::new(0)),
            epochs: Arc::new(EpochLedger::new()),
            halted: Arc::new(tokio::sync::Notify::new()),
            abandoned_rounds: Arc::new(AtomicU64::new(0)),
        };

        this.clone()
            .spawn_rekey_process(rekey_done_notifier_tx, shutdown_rx);
        this
    }

    pub fn new_from_components<T: AsRef<[u8]>>(
        toolset: Toolset<R>,
        local_is_initiator: bool,
        sender: S,
        receiver: I,
        psks: &[T],
    ) -> Self {
        let container = PeerSessionCrypto::new(toolset, local_is_initiator);
        Self::new(sender, receiver, container, psks)
    }

    /// How many rekey rounds ended in an error and were reset on this end. A round reset here
    /// may still be finished by the other end, so a link that lost frames across such a reset
    /// cannot be resumed with the two ends on one key version.
    pub fn abandoned_rounds(&self) -> u64 {
        self.abandoned_rounds.load(Ordering::SeqCst)
    }

    pub fn is_rekeying(&self) -> bool {
        self.role() != RekeyRole::Idle
    }

    /// Triggers a rekey without sending an attached payload
    pub async fn trigger_rekey(&self, wait_for_completion: bool) -> Result<(), CryptError> {
        self.trigger_rekey_with_payload(None, wait_for_completion)
            .await
            .map(|_| ())
    }

    /// Supposing the payload is Some: Returns Ok(None) if the payload was sent along with the rekey bundle,
    /// otherwise, returns the attached payload for later use.
    ///
    /// if wait_for_completon is false, this function will not wait for the rekey process to complete
    pub async fn trigger_rekey_with_payload(
        &self,
        attached_payload: Option<P>,
        wait_for_completion: bool,
    ) -> Result<Option<P>, CryptError> {
        let mut attached_payload = attached_payload;
        self.trigger_rekey_retaining_payload(&mut attached_payload, wait_for_completion)
            .await
    }

    /// [`Self::trigger_rekey_with_payload`], except that a payload the call could not send stays
    /// in `attached_payload` when it fails, so the caller keeps it. It leaves only by riding the
    /// round's first frame or by coming back in `Ok(Some(_))`.
    pub async fn trigger_rekey_retaining_payload(
        &self,
        attached_payload: &mut Option<P>,
        wait_for_completion: bool,
    ) -> Result<Option<P>, CryptError> {
        self.trigger_round(attached_payload, wait_for_completion, None)
            .await
            .map(|triggered| triggered.unsent)
    }

    /// Starts one steered round building `tag` (the Leader's key-epoch apply, §5.1) and returns
    /// the version it builds on. A round already in flight is waited out first, and this side's
    /// plain rekeys stand aside meanwhile, so local contention cannot happen; only the peer's can,
    /// and [`Self::await_epoch_round`] reports it as `Superseded`.
    pub async fn trigger_rekey_with_profile(&self, tag: KeyEpochTag) -> Result<u32, CryptError> {
        let _priority = self.epochs.claim_priority();
        loop {
            let mut round_ends = self.epochs.subscribe();
            if let Some(from) = self
                .trigger_round(&mut None, false, Some(tag))
                .await?
                .sent_from
            {
                return Ok(from);
            }
            round_ends
                .changed()
                .await
                .map_err(|_| citadel_io::error!(citadel_io::ErrorCode::RekeyHalted))?;
        }
    }

    async fn trigger_round(
        &self,
        attached_payload: &mut Option<P>,
        wait_for_completion: bool,
        epoch: Option<KeyEpochTag>,
    ) -> Result<Triggered<P>, CryptError> {
        // CBD: Checkpoint RKT-0
        let rkt_start = citadel_io::time::Instant::now();
        log::info!(target: "citadel", "[CBD-RKT-0] Client {} entry: wait_for_completion={}, role={:?}, state={:?}, elapsed=0ms",
            self.cid, wait_for_completion, self.role(), self.state());
        log::info!(target: "citadel", "Client {} manually triggering rekey", self.cid);

        // CBD: Checkpoint RKT-0a - Attempting to acquire rekey trigger semaphore
        log::info!(target: "citadel", "[CBD-RKT-0a] Client {} attempting to acquire rekey trigger semaphore: elapsed={}ms",
            self.cid, rkt_start.elapsed().as_millis());

        let _permit = self
            .rekey_trigger_semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| citadel_io::error!(citadel_io::ErrorCode::RekeySemaphoreClosed))?;

        // CBD: Checkpoint RKT-0b - Semaphore acquired
        log::info!(target: "citadel", "[CBD-RKT-0b] Client {} acquired rekey trigger semaphore: elapsed={}ms",
            self.cid, rkt_start.elapsed().as_millis());

        if epoch.is_none() && self.epochs.has_priority() {
            // A steered round is waiting to start: a plain rekey would only contend with it. The
            // payload goes out without a rekey; the steered round's end notifies the messenger.
            return Ok(Triggered::unsent(attached_payload.take()));
        }

        // Snapshot the current version BEFORE doing any work
        let version_at_entry = self.session_crypto_state.latest_usable_version();
        log::info!(target: "citadel", "[CBD-RKT-0c] Client {} version_at_entry={}: elapsed={}ms",
            self.cid, version_at_entry, rkt_start.elapsed().as_millis());

        // Check if a rekey is already pending (declared but not yet completed)
        // This prevents overlapping rekeys from targeting the same version
        let declared_version = self.session_crypto_state.declared_next_version();
        if declared_version > version_at_entry {
            // Check for stale declared_version: if it's been pending for too long without
            // completing, the original rekey likely failed (e.g., BobToAlice never received).
            // In this case, reset declared_version and proceed with new rekey.
            //
            // Note: We don't check role here because in bidirectional scenarios (C2S stress tests),
            // the role is constantly switching between Leader/Loser due to incoming rekeys from
            // the peer. The 60s timeout is sufficient to determine something is stuck.
            const DECLARED_VERSION_STALENESS_TIMEOUT_SECS: u64 = 60;
            let now = UNIX_EPOCH.elapsed().unwrap_or_default().as_secs();
            let declared_at = self.declared_version_set_at.load(Ordering::Relaxed);
            let age_secs = now.saturating_sub(declared_at);
            let role = self.role();

            // Consider stale if:
            // 1. Enough time has passed since declared_version was set
            // 2. declared_at is non-zero (was actually set)
            if declared_at > 0 && age_secs > DECLARED_VERSION_STALENESS_TIMEOUT_SECS {
                log::warn!(target: "citadel", "[CBD-RKT-STALE-RECOVERY] Client {} resetting stale declared_version: declared={}, current={}, age={}s (> {}s threshold), role={:?}",
                    self.cid, declared_version, version_at_entry, age_secs, DECLARED_VERSION_STALENESS_TIMEOUT_SECS, role);

                // Reset declared_version to current_version to allow new rekeys
                self.session_crypto_state.sync_declared_version();
                self.declared_version_set_at.store(0, Ordering::Relaxed);

                // Fall through to proceed with new rekey instead of returning early
            } else {
                log::info!(target: "citadel", "[CBD-RKT-0c2] Client {} rekey already pending (declared={}, current={}, age={}s, role={:?}): returning payload",
                    self.cid, declared_version, version_at_entry, age_secs, role);
                // No notification here. The pending rekey sends one when it concludes
                // (spawn_rekey_process: Some on success, None on error or exit). The
                // messenger's queue drainer is the caller that lands here, and it treats
                // any notification as "retry now": a None sent from this line woke it
                // straight back into this same early return, a busy loop for as long as
                // the rekey stayed pending.
                return Ok(Triggered::unsent(attached_payload.take()));
            }
        }

        let state = self.state();
        if state == RekeyState::Halted {
            return Err(citadel_io::error!(citadel_io::ErrorCode::RekeyHalted));
        }

        // Don't start a new rekey if one is already in progress in the background loop
        let role = self.role();
        if role != RekeyRole::Idle {
            log::debug!(target: "citadel", "[CBD-RKT-0d] Client {} rekey already in progress (role={:?})",
                self.cid, role);

            // If wait_for_completion=false, return immediately with payload
            if !wait_for_completion {
                // No notification: the ongoing rekey sends one when it concludes. See the
                // "rekey already pending" return above.
                return Ok(Triggered::unsent(attached_payload.take()));
            }

            // If wait_for_completion=true, register a listener and wait for the ongoing rekey to finish
            log::debug!(target: "citadel", "[CBD-RKT-0e] Client {} waiting for ongoing rekey to complete", self.cid);

            // Check version BEFORE registering listener to handle the race where rekey
            // completed between the role check above and now.
            let current_version = self.session_crypto_state.latest_usable_version();
            if current_version > version_at_entry {
                log::debug!(target: "citadel", "[CBD-RKT-0e2] Client {} version already advanced from {} to {} (race avoided)",
                    self.cid, version_at_entry, current_version);
                return Ok(Triggered::unsent(None));
            }

            let (tx, rx) = citadel_io::tokio::sync::oneshot::channel();
            if self.local_listener.lock().replace(tx).is_some() {
                log::warn!(target: "citadel", "Replaced local listener while waiting for ongoing rekey");
            }

            // Use timeout to prevent infinite blocking if notification is missed
            // (e.g., rekey completed between version check above and listener registration)
            const WAIT_TIMEOUT: Duration = Duration::from_secs(5);
            match citadel_io::time::timeout(WAIT_TIMEOUT, rx).await {
                Ok(Ok(_)) => {
                    // Notification received successfully
                    log::debug!(target: "citadel", "[CBD-RKT-0e3] Client {} received rekey completion notification", self.cid);
                }
                Ok(Err(_)) => {
                    // Sender dropped (rekey failed or error path)
                    log::debug!(target: "citadel", "[CBD-RKT-0e4] Client {} listener sender dropped", self.cid);
                }
                Err(_) => {
                    // Timeout - check version to see if rekey completed
                    log::debug!(target: "citadel", "[CBD-RKT-0e5] Client {} wait timeout, checking version", self.cid);
                }
            }

            // After waiting (or timeout), check if version advanced. If so, rekey completed successfully.
            let current_version = self.session_crypto_state.latest_usable_version();
            if current_version > version_at_entry {
                log::debug!(target: "citadel", "[CBD-RKT-0f] Client {} version advanced from {} to {} after waiting",
                    self.cid, version_at_entry, current_version);
                return Ok(Triggered::unsent(None));
            }

            // Version didn't advance - the ongoing rekey might have been cancelled or failed.
            // Fall through to start a new rekey.
            log::debug!(target: "citadel", "[CBD-RKT-0g] Client {} version unchanged after waiting ({}); proceeding with new rekey",
                self.cid, current_version);
        }

        // CBD: Checkpoint RKT-2
        log::info!(target: "citadel", "[CBD-RKT-2] Client {} getting constructor: elapsed={}ms",
            self.cid, rkt_start.elapsed().as_millis());

        // Retry loop for handling stale version race condition.
        // In high-contention scenarios, the version may advance between capturing the snapshot
        // and sending AliceToBob. Rather than returning to caller (who may not retry properly),
        // we loop here with a max retry count.
        const MAX_STALE_VERSION_RETRIES: u32 = 5;
        let mut stale_version_retry_count = 0u32;

        'rekey_attempt: loop {
            if stale_version_retry_count >= MAX_STALE_VERSION_RETRIES {
                log::warn!(target: "citadel", "[CBD-RKT-STALE-MAX] Client {} exceeded max stale version retries ({})",
                    self.cid, MAX_STALE_VERSION_RETRIES);
                // Notify messenger layer before returning error to prevent deadlock
                let _ = self.rekey_done_notifier_tx.send(None);
                return Err(citadel_io::error!(
                    citadel_io::ErrorCode::RekeyStaleVersionRetriesExceeded,
                    MAX_STALE_VERSION_RETRIES
                ));
            }

            // Get metadata for the rekey (refresh on each retry attempt)
            let metadata = self.get_rekey_metadata();
            let next_version = metadata.next_version;

            let (source_ratchet, earliest_ratchet_version, latest_ratchet_version) = {
                // Check if the version has already advanced (background loop completed a rekey)
                let current_version = self.session_crypto_state.latest_usable_version();
                if current_version > version_at_entry {
                    log::info!(target: "citadel", "[CBD-RKT-2b] Client {} version already advanced from {} to {}; rekey not needed, returning payload",
                    self.cid, version_at_entry, current_version);
                    // CRITICAL: Notify messenger layer that a rekey completed (not by us, but by
                    // receiving a peer's rekey). Without this, the messenger's background task may
                    // be waiting on on_rekey_finish_listener.recv() while messages are queued,
                    // causing deadlock. Send None to indicate "check queue" rather than success.
                    let _ = self.rekey_done_notifier_tx.send(None);
                    return Ok(Triggered::unsent(attached_payload.take()));
                }

                let source_ratchet = self.session_crypto_state.claim_next_constructor_source();
                let earliest_ratchet_version = self
                    .session_crypto_state
                    .toolset()
                    .read()
                    .get_oldest_ratchet_version();
                let latest_ratchet_version = self.session_crypto_state.latest_usable_version();
                (
                    source_ratchet,
                    earliest_ratchet_version,
                    latest_ratchet_version,
                )
            };

            // Taken before the first await: the claim above already holds
            // update_in_progress, and a drop at any await before the send
            // must release it.
            let unsent_claim = source_ratchet
                .is_some()
                .then(|| UnsentRekeyClaim::new(self, next_version));

            // Offload the keygen (new_alice), stage0_alice and serialization: the
            // KEM work stalls every task sharing this thread when run inline.
            let prepared = match source_ratchet {
                Some(source_ratchet) => citadel_io::spawn_blocking(move || {
                    let constructor = match epoch {
                        None => source_ratchet.next_alice_constructor(),
                        Some(tag) => Some(
                            source_ratchet
                                .next_alice_constructor_for(&tag.profile)
                                .ok_or_else(|| {
                                    citadel_io::error!(
                                        citadel_io::ErrorCode::KeyEpochUnsupportedRatchet,
                                        citadel_io::Dbg(tag.profile.level())
                                    )
                                })?,
                        ),
                    };
                    let Some(constructor) = constructor else {
                        return Ok(None);
                    };
                    let transfer = constructor.stage0_alice().ok_or_else(|| {
                        citadel_io::error!(citadel_io::ErrorCode::RekeyInitialTransferFailed)
                    })?;
                    let payload = bincode::serialize(&transfer)
                        .map_err(|err| CryptError::rekey_update(format!("{err:?}")))?;
                    Ok::<_, CryptError>(Some((constructor, payload)))
                })
                .await
                .map_err(|_| {
                    citadel_io::error!(citadel_io::ErrorCode::RekeyJoinError, "stage0_alice")
                })??,
                None => None,
            };

            // CBD: Version snapshot before sending AliceToBob
            log::info!(target: "citadel", "[CBD-RKT-VERSION] Client {} local snapshot before AliceToBob: earliest={}, latest={}, role={:?}, state={:?}",
            self.cid, earliest_ratchet_version, latest_ratchet_version, self.role(), self.state());

            // CBD: Checkpoint RKT-3
            log::info!(target: "citadel", "[CBD-RKT-3] Client {} got constructor (is_some={}): elapsed={}ms",
            self.cid, prepared.is_some(), rkt_start.elapsed().as_millis());

            if let Some((constructor, payload)) = prepared {
                // For wait_for_completion=true, register listener BEFORE sending to avoid missing notification
                let rx = if wait_for_completion {
                    // CBD: Checkpoint RKT-6
                    log::info!(target: "citadel", "[CBD-RKT-6] Client {} registering listener before sending: elapsed={}ms",
                    self.cid, rkt_start.elapsed().as_millis());

                    let (tx, rx) = citadel_io::tokio::sync::oneshot::channel();
                    if self.local_listener.lock().replace(tx).is_some() {
                        log::error!(target: "citadel", "Replaced local listener; this should not happen");
                    }
                    Some(rx)
                } else {
                    None
                };

                // CBD: Checkpoint RKT-4
                log::info!(target: "citadel", "[CBD-RKT-4] Client {} sending AliceToBob: elapsed={}ms",
                self.cid, rkt_start.elapsed().as_millis());

                // Declare the next version BEFORE sending (ensures sequential targeting)
                let declared_version = self.session_crypto_state.declare_next_version();
                // Track when declared_version was set for staleness detection
                self.declared_version_set_at.store(
                    UNIX_EPOCH.elapsed().unwrap_or_default().as_secs(),
                    Ordering::Relaxed,
                );
                log::debug!(target: "citadel", "[CBD-RKT-VERSION] Client {} declared version {} before send",
                self.cid, declared_version);

                // CRITICAL: Store constructor BEFORE sending AliceToBob to prevent race condition.
                // The spawn_rekey_process loop may receive the peer's BobToAlice response before
                // this function stores the constructor. If we're Leader (got Contended from peer's
                // AliceToBob), we'd skip the BobToAlice as "stale" due to missing constructor,
                // causing a deadlock where we wait forever for another BobToAlice.
                {
                    let mut constructors = self.constructors.lock();
                    if constructors.insert(next_version, constructor).is_some() {
                        log::warn!(target: "citadel", "Replaced constructor for next_version={next_version}; concurrent rekey attempt detected");
                    }
                    self.epochs.stage(next_version, epoch);
                }

                // CRITICAL: Set update_in_progress toggle BEFORE sending AliceToBob.
                // This ensures that if both peers call trigger_rekey simultaneously (0ms delay),
                // when either receives the other's AliceToBob and calls update_sync_safe, the toggle
                // will already be ON. The local_is_initiator tiebreaker in update_sync_safe will then
                // correctly determine that only the initiator should commit (continue processing),
                // while the non-initiator returns Contended and waits.
                // Without this, both sides could commit the same version with different keys,
                // leading to a version mismatch error and eventual timeout.
                let _ = self
                    .session_crypto_state
                    .update_in_progress
                    .toggle_on_if_untoggled();

                // CRITICAL: Re-check version before sending AliceToBob.
                // Between capturing latest_ratchet_version (line ~420) and now, other rekeys may have
                // completed, advancing the version. If we send AliceToBob with stale version info,
                // the receiver will skip it as stale and wait for a fresh message that will never come
                // (since we already sent "our" message for this rekey attempt).
                // Fix: Loop back and retry with fresh version info.
                let current_version = self.session_crypto_state.latest_usable_version();
                if current_version != latest_ratchet_version {
                    log::info!(target: "citadel", "[CBD-RKT-STALE-RETRY] Client {} stale version detected ({} -> {}), retrying attempt {}/{}",
                    self.cid, latest_ratchet_version, current_version, stale_version_retry_count + 1, MAX_STALE_VERSION_RETRIES);
                    // Release the declared version, constructor, toggle and
                    // listener so the next iteration can proceed
                    drop(unsent_claim);
                    // Small delay to let concurrent rekeys settle
                    citadel_io::time::sleep(Duration::from_millis(1)).await;
                    // Increment retry counter and loop back
                    stale_version_retry_count += 1;
                    continue 'rekey_attempt;
                }

                let message = match epoch {
                    None => RatchetMessage::AliceToBob {
                        payload,
                        earliest_ratchet_version,
                        latest_ratchet_version,
                        attached_payload: attached_payload.take(),
                        metadata,
                    },
                    Some(epoch) => RatchetMessage::EpochAliceToBob {
                        payload,
                        earliest_ratchet_version,
                        latest_ratchet_version,
                        metadata,
                        epoch,
                    },
                };
                self.sender
                    .lock()
                    .await
                    .send(message)
                    .await
                    .map_err(|_err| {
                        citadel_io::error!(citadel_io::ErrorCode::RekeySinkSendError)
                    })?;
                if let Some(claim) = unsent_claim {
                    claim.sent();
                }

                // CBD: Checkpoint RKT-5
                log::info!(target: "citadel", "[CBD-RKT-5] Client {} sent AliceToBob: elapsed={}ms",
                self.cid, rkt_start.elapsed().as_millis());
                log::debug!(target: "citadel", "Client {} sent initial AliceToBob transfer", self.cid);

                // For wait_for_completion=false, return immediately
                if !wait_for_completion {
                    // CBD: Checkpoint RKT-FINAL (no-wait path)
                    log::info!(target: "citadel", "[CBD-RKT-FINAL] Client {} returning without wait: elapsed={}ms",
                    self.cid, rkt_start.elapsed().as_millis());
                    return Ok(Triggered::sent(metadata.current_version));
                }

                // Block until the entire rekey is finished, with timeout+version-check fallback.
                // This prevents indefinite blocking if the listener notification is missed
                // (e.g., due to stale message skipping or rare race conditions).
                const WAIT_TIMEOUT: Duration = Duration::from_secs(10);
                // A ceiling on the whole wait, not just on one slice of it.
                //
                // The loop below used to `continue` forever whenever a slice
                // timed out without the version advancing -- and it does that
                // while still holding `_permit`, the single permit of
                // `rekey_trigger_semaphore` acquired at the top of this
                // function. So one rekey the peer never answers (it stale-skips
                // our AliceToBob, for instance) wedged EVERY later rekey on the
                // session, and in Perfect mode messaging waits on rekeys.
                //
                // 60s matches DECLARED_VERSION_STALENESS_TIMEOUT_SECS above,
                // which is this file's existing answer to "how long before we
                // call a rekey stuck". Failing here releases the permit and
                // lets the next attempt run; the caller decides whether to
                // retry.
                const OVERALL_WAIT_TIMEOUT: Duration = Duration::from_secs(60);
                let wait_deadline = citadel_io::time::Instant::now() + OVERALL_WAIT_TIMEOUT;
                let mut rx = rx.unwrap();
                loop {
                    match citadel_io::time::timeout(WAIT_TIMEOUT, &mut rx).await {
                        Ok(Ok(_)) => {
                            // Notification received successfully
                            log::info!(target: "citadel", "[CBD-RKT-FINAL] Client {} rekey completed successfully: elapsed={}ms",
                            self.cid, rkt_start.elapsed().as_millis());
                            break;
                        }
                        Ok(Err(_)) => {
                            // Sender dropped - check if version advanced anyway
                            let current_version = self.session_crypto_state.latest_usable_version();
                            if current_version > version_at_entry {
                                log::info!(target: "citadel", "[CBD-RKT-FINAL] Client {} listener dropped but version advanced {} -> {}: elapsed={}ms",
                                self.cid, version_at_entry, current_version, rkt_start.elapsed().as_millis());
                                break;
                            }
                            return Err(citadel_io::error!(
                                citadel_io::ErrorCode::RekeyListenerDropped
                            ));
                        }
                        Err(_) => {
                            // Timeout - check if version advanced
                            let current_version = self.session_crypto_state.latest_usable_version();
                            if current_version > version_at_entry {
                                log::info!(target: "citadel", "[CBD-RKT-FINAL] Client {} timeout but version advanced {} -> {}: elapsed={}ms",
                                self.cid, version_at_entry, current_version, rkt_start.elapsed().as_millis());
                                break;
                            }
                            // Version unchanged after this slice. Keep waiting,
                            // but not forever -- see OVERALL_WAIT_TIMEOUT.
                            if citadel_io::time::Instant::now() >= wait_deadline {
                                log::warn!(target: "citadel", "[CBD-RKT-WAIT] Client {} giving up on rekey after {}ms, version still {}; releasing the rekey semaphore",
                                self.cid, rkt_start.elapsed().as_millis(), current_version);
                                return Err(citadel_io::error!(
                                    citadel_io::ErrorCode::RekeyMessageTimeout
                                ));
                            }
                            log::debug!(target: "citadel", "[CBD-RKT-WAIT] Client {} waiting for listener, version unchanged at {}: elapsed={}ms",
                            self.cid, current_version, rkt_start.elapsed().as_millis());
                        }
                    }
                }

                return Ok(Triggered::sent(metadata.current_version));
            } else {
                // CBD: Checkpoint RKT-7 (constructor=None path)
                log::info!(target: "citadel", "[CBD-RKT-7] Client {} constructor is None, returning payload: elapsed={}ms",
                self.cid, rkt_start.elapsed().as_millis());
                // CRITICAL: Notify messenger layer to retry queue draining.
                // Without this, the background task waits forever on recv() while
                // messages sit in the queue, causing a deadlock in Perfect mode.
                let _ = self.rekey_done_notifier_tx.send(None);
                return Ok(Triggered::unsent(attached_payload.take()));
            }
        } // end 'rekey_attempt loop
    }

    fn spawn_rekey_process(
        self,
        rekey_done_notifier_tx: tokio::sync::mpsc::UnboundedSender<Option<R>>,
        shutdown_rx: tokio::sync::oneshot::Receiver<()>,
    ) {
        struct DropWrapper {
            state: Arc<Atomic<RekeyState>>,
            role: Arc<Atomic<RekeyRole>>,
            halted: Arc<tokio::sync::Notify>,
        }

        impl Drop for DropWrapper {
            fn drop(&mut self) {
                self.state.store(RekeyState::Halted, Ordering::SeqCst);
                self.role.store(RekeyRole::Idle, Ordering::Relaxed);
                self.halted.notify_waiters();
            }
        }

        let cid = self.cid;
        let time_since_last_packet = self.last_received_message.clone();
        // Cloned out before `self` moves into `task`, so the exit path below can
        // still reach the waiters. See `combined`.
        let listener_on_exit = self.local_listener.clone();
        let notifier_on_exit = rekey_done_notifier_tx.clone();

        let task = async move {
            let _drop_wrapper = DropWrapper {
                state: self.state.clone(),
                role: self.role.clone(),
                halted: self.halted.clone(),
            };

            let mut listener = { self.receiver.lock().take().unwrap() };
            loop {
                self.set_state(RekeyState::Running);
                let result = self.rekey(&mut listener).await;
                self.set_state(RekeyState::Idle);
                self.set_role(RekeyRole::Idle);
                self.publish_round_end();

                match result {
                    Ok(latest_ratchet) => {
                        // Alert any local callers waiting for rekeying to finish
                        if let Err(_err) = rekey_done_notifier_tx.send(Some(latest_ratchet.clone()))
                        {
                            log::warn!(target: "citadel", "Failed to send rekey done notification");
                        }

                        // Alert any passive background listeners wanting to keep track of each
                        // time a rekey finishes, independent of who initiated the rekey
                        if let Some(notifier) = self.local_listener.lock().take() {
                            let _ = notifier.send(latest_ratchet);
                        }
                    }

                    Err(err) => {
                        // Any round that failed short of the manager's own end was reset here and
                        // may still be finished by the other end.
                        if err.code != citadel_io::ErrorCode::RekeyUnexpectedEndOfStream {
                            let _ = self.abandoned_rounds.fetch_add(1, Ordering::SeqCst);
                        }
                        // Drop any pending listener so waiters don't block indefinitely.
                        // The sender being dropped will cause rx.await to return Err.
                        let _ = self.local_listener.lock().take();

                        // Reset declared_next_version to allow future rekey attempts.
                        // Without this, declared_version stays ahead of latest_usable_version,
                        // causing all future trigger_rekey calls to return immediately
                        // with "rekey already pending" at the declared_version check.
                        self.session_crypto_state.sync_declared_version();

                        if err.code == citadel_io::ErrorCode::RekeyUnexpectedEndOfStream {
                            // Only log if we're the ones initiating shutdown (shutdown_tx still exists)
                            if self.shutdown().is_some() {
                                log::debug!(target: "citadel", "Client {} rekey process ending (fatal error: {err:?})", self.cid);
                            } else {
                                // Already shut down by peer - this is expected
                                log::trace!(target: "citadel", "Client {} rekey process already shut down", self.cid);
                            }
                            break;
                        } else {
                            log::warn!(target: "citadel", "Client {} rekey error: {err:?}", self.cid);

                            // CRITICAL: Notify messenger layer that a rekey attempt failed.
                            // This prevents deadlock in Perfect mode where:
                            // 1. Messages are queued waiting for on_rekey_finish_listener.recv()
                            // 2. Rekey fails with non-fatal error
                            // 3. This loop waits for new messages on receiver.next().await
                            // 4. No new trigger_rekey() is called (all messages are queued)
                            // 5. Both wait for each other forever!
                            //
                            // By sending None, the messenger layer knows to retry sending queued messages.
                            let _ = rekey_done_notifier_tx.send(None);
                        }
                    }
                }
            }
        };

        let shutdown_rx_task = async move {
            let _ = shutdown_rx.await;
            // Do not immediately stop, since some packets may still be in transit
            loop {
                let now = UNIX_EPOCH.elapsed().unwrap_or_default().as_secs();
                // Break once we've observed at least 2 seconds without any inbound packets
                if time_since_last_packet.load(Ordering::Relaxed) < now.saturating_sub(2) {
                    log::trace!(target: "citadel", "Shutting down since last packet has not been received in 2s");
                    break;
                }

                citadel_io::time::sleep(Duration::from_millis(500)).await;
            }
        };

        let combined = async move {
            tokio::select! {
                _ = shutdown_rx_task => {
                    log::warn!(target: "citadel", "Client {cid} rekey process shutting down due to shutdown signal");
                },
                _ = task => {
                    log::warn!(target: "citadel", "Client {cid} rekey process shutting down");
                }
            }

            // Whichever branch won, this process is over: nothing will drive a
            // rekey to completion again. A caller parked in trigger_rekey's
            // wait loop is waiting for exactly two things -- a listener
            // notification, or `latest_usable_version` advancing -- and neither
            // can now happen. That loop treats a wait timeout as "the rekey
            // might still complete" and goes round again, so without this it
            // waits forever.
            //
            // That is the wedge behind the reconnection-suite timeouts: the C2S
            // disconnect these tests perform tears the session down mid-rekey,
            // shutdown() ends this task, and the triggering side hangs until the
            // outer 240s test budget fires -- 150x a normal rekey, which is why
            // it reads as a hang and not as slowness.
            //
            // Dropping the sender resolves the caller's oneshot with Err, which
            // its existing "sender dropped" arm turns into a prompt
            // RekeyListenerDropped (after re-checking the version, in case the
            // rekey did land first). The rekey() error path a few lines up
            // already does this -- "Drop any pending listener so waiters don't
            // block indefinitely" -- it just was never done on this exit.
            if listener_on_exit.lock().take().is_some() {
                log::warn!(target: "citadel", "Client {cid} rekey process ended with a caller still waiting; waking it");
            }
            // Same reasoning for the messenger layer, which parks on this
            // channel while messages sit queued.
            let _ = notifier_on_exit.send(None);
        };

        drop(citadel_io::spawn(combined));
    }

    /// Runs a single round of re-keying, listening to events and returning
    /// once a single re-key occurs. This function is intended to be used in a loop
    /// to continuously be ready for re-keying.
    async fn rekey(&self, receiver: &mut I) -> Result<R, CryptError> {
        log::trace!(target: "citadel", "Client {} starting rekey with initial role {:?}", self.cid, self.role());

        // Create a guard that will reset toggle_off() on early error returns.
        // This ensures toggle is always reset even if we exit via an error path.
        // The guard is armed immediately and disarmed only on successful completion.
        let mut toggle_guard = ToggleGuard::new(&self.session_crypto_state.update_in_progress);
        toggle_guard.arm();

        // First synchronize state with peer
        let metadata = self.get_rekey_metadata();

        let is_initiator = self.is_initiator;
        let mut completed_as_leader = false;
        let mut completed_as_loser = false;
        let mut stale_message_count = 0;
        const MAX_STALE_MESSAGES: u32 = 20; // Allow stale messages for high-contention scenarios, but not infinite

        // When idle (role == Idle), wait indefinitely for messages. Both sides
        // already have symmetric keys from the initial KEX, so the connection
        // can remain idle without any rekey activity.
        //
        // When a rekey round is in progress (role != Idle), apply a timeout.
        // Under extreme contention (0ms delay, both sides rekeying simultaneously),
        // a race condition can cause protocol messages to be treated as stale,
        // leaving both sides waiting for messages that never arrive. The timeout
        // allows recovery via error handling and retry.
        const ACTIVE_REKEY_TIMEOUT: Duration = Duration::from_secs(60);
        // The local declaration (declared version, when declared) that was
        // outstanding at the previous Idle tick. See the Idle branch below.
        let mut declaration_at_last_idle_tick: Option<(u32, u64)> = None;
        // When this side left Idle, plus ACTIVE_REKEY_TIMEOUT: the round's deadline. Per round,
        // not per message: a message that is not part of the round (a `JustMessage`, say)
        // must not extend it, or steady traffic keeps a stuck round alive and rekeying stops.
        let mut round_deadline: Option<citadel_io::time::Instant> = None;

        loop {
            let msg = if self.role() != RekeyRole::Idle {
                let deadline = *round_deadline
                    .get_or_insert_with(|| citadel_io::time::Instant::now() + ACTIVE_REKEY_TIMEOUT);
                let now = citadel_io::time::Instant::now();
                let remaining = if deadline > now {
                    deadline.duration_since(now)
                } else {
                    Duration::ZERO
                };
                match citadel_io::time::timeout(remaining, receiver.next()).await {
                    Ok(msg) => msg,
                    Err(_) => {
                        log::warn!(target: "citadel", "Client {} rekey message timeout (role={:?}, state={:?}), resetting for retry",
                            self.cid, self.role(), self.state());
                        return Err(citadel_io::error!(
                            citadel_io::ErrorCode::RekeyMessageTimeout
                        ));
                    }
                }
            } else {
                round_deadline = None;
                // Idle is not always idle: trigger_rekey declares a version and sends
                // AliceToBob without leaving Idle, and the role only changes when the
                // peer answers. If the peer never does, nothing else ends the round,
                // and every Perfect-mode message queued behind it waits forever. So a
                // declaration that is still outstanding, unchanged, one full tick
                // later (at least ACTIVE_REKEY_TIMEOUT old) is abandoned here; the
                // error path resets it and notifies the messenger.
                match citadel_io::time::timeout(ACTIVE_REKEY_TIMEOUT, receiver.next()).await {
                    Ok(msg) => msg,
                    Err(_) => {
                        let outstanding = self.outstanding_declaration();
                        if outstanding.is_some() && outstanding == declaration_at_last_idle_tick {
                            log::warn!(target: "citadel", "Client {} abandoning rekey the peer never answered (declared, current)={:?}",
                                self.cid, (self.session_crypto_state.declared_next_version(), self.session_crypto_state.latest_usable_version()));
                            return Err(citadel_io::error!(
                                citadel_io::ErrorCode::RekeyMessageTimeout
                            ));
                        }
                        declaration_at_last_idle_tick = outstanding;
                        continue;
                    }
                }
            };
            self.last_received_message.store(
                UNIX_EPOCH.elapsed().unwrap_or_default().as_secs(),
                Ordering::Relaxed,
            );
            let (msg, epoch_tag) = epochs::split_epoch_round(msg);
            match msg {
                Some(RatchetMessage::AliceToBob {
                    payload,
                    earliest_ratchet_version,
                    latest_ratchet_version,
                    attached_payload,
                    metadata: peer_metadata,
                }) => {
                    if let Some(attached_payload) = attached_payload {
                        let _ = self.attached_payload_tx.send(attached_payload);
                    }

                    let status = {
                        log::debug!(target: "citadel", "Client {} received AliceToBob", self.cid);

                        // Process the AliceToBob message as Bob
                        let transfer = citadel_io::decode::deserialize(&payload)
                            .map_err(|err| CryptError::rekey_update(err.to_string()))?;

                        let _cid = self.session_crypto_state.cid();
                        // Single toolset read for this phase
                        let local_latest_ratchet_version =
                            self.session_crypto_state.latest_usable_version();
                        let (local_earliest_ratchet_version, next_opts) = {
                            let read = self.session_crypto_state.toolset().read();
                            let target_version =
                                if read.get_ratchet(local_latest_ratchet_version).is_none() {
                                    local_latest_ratchet_version.saturating_sub(1)
                                } else {
                                    local_latest_ratchet_version
                                };
                            let ratchet =
                                read.get_ratchet(target_version).cloned().ok_or_else(|| {
                                    citadel_io::error!(
                                        citadel_io::ErrorCode::RekeyStackedRatchetFailed
                                    )
                                })?;
                            let next_opts = match &epoch_tag {
                                None => Ok(ratchet.get_next_constructor_opts()),
                                Some(tag) => ratchet.next_constructor_opts_for(&tag.profile),
                            };
                            (read.get_oldest_ratchet_version(), next_opts)
                        };

                        // CBD: Version snapshot upon receiving AliceToBob
                        log::info!(target: "citadel", "[CBD-RKT-VERSION] Client {} recv AliceToBob: peer_earliest={}, peer_latest={}, local_earliest={}, local_latest={}, role={:?}, state={:?}",
                            self.cid, earliest_ratchet_version, latest_ratchet_version, local_earliest_ratchet_version, local_latest_ratchet_version, self.role(), self.state());
                        log::info!(target: "citadel", "[CBD-RKT-PROC-1] Client {} starting validation, peer_meta={:?}", self.cid, peer_metadata);

                        // Validate against our barrier. We only care about the latest version, since the
                        // earliest version may still be syncing
                        if latest_ratchet_version != local_latest_ratchet_version {
                            // Check if this is a stale message from a previous round (peer is behind)
                            if latest_ratchet_version < local_latest_ratchet_version {
                                stale_message_count += 1;
                                log::debug!(target: "citadel", "[CBD-RKT-STALE] Client {} ignoring stale AliceToBob (barrier): peer_latest={}, local_latest={}, stale_count={}/{}",
                                    self.cid, latest_ratchet_version, local_latest_ratchet_version, stale_message_count, MAX_STALE_MESSAGES);
                                // Clean up any constructor for this stale version
                                let _ =
                                    self.constructors.lock().remove(&peer_metadata.next_version);

                                if stale_message_count >= MAX_STALE_MESSAGES {
                                    // Too many stale messages - break to resync
                                    return Err(citadel_io::error!(
                                        citadel_io::ErrorCode::RekeyTooManyStaleResync,
                                        stale_message_count,
                                        latest_ratchet_version,
                                        local_latest_ratchet_version
                                    ));
                                }
                                log::info!(target: "citadel", "[CBD-RKT-SKIP-BARRIER] Client {} skipping stale AliceToBob (barrier mismatch), waiting for fresh message", self.cid);
                                continue; // Skip this stale message and wait for fresh ones
                            }
                            // Peer is ahead - this is a real desync error
                            log::warn!(target: "citadel", "[CBD-RKT-BARRIER] Client {} mismatch: peer=({}-{}), local=({}-{}), role={:?}, state={:?}",
                                self.cid, earliest_ratchet_version, latest_ratchet_version, local_earliest_ratchet_version, local_latest_ratchet_version, self.role(), self.state());
                            return Err(citadel_io::error!(
                                citadel_io::ErrorCode::RekeyBarrierMismatch,
                                earliest_ratchet_version,
                                latest_ratchet_version,
                                local_earliest_ratchet_version,
                                local_latest_ratchet_version
                            ));
                        }

                        // If we're Leader and have no constructor, it's a stale AliceToBob from a
                        // simultaneous rekey that was superseded. Skip it.
                        // BUT: If we're Idle, lack of constructor is normal - the peer is initiating
                        // a new rekey and we'll act as Bob. Only skip in Leader role.
                        if self.role() == RekeyRole::Leader {
                            let has_constructor = self
                                .constructors
                                .lock()
                                .contains_key(&peer_metadata.next_version);
                            if !has_constructor {
                                stale_message_count += 1;
                                log::debug!(target: "citadel", "[CBD-RKT-STALE] Client {} (Leader) ignoring AliceToBob with no constructor (from superseded simultaneous rekey): next_version={}, stale_count={}/{}",
                                    self.cid, peer_metadata.next_version, stale_message_count, MAX_STALE_MESSAGES);

                                if stale_message_count >= MAX_STALE_MESSAGES {
                                    return Err(citadel_io::error!(
                                        citadel_io::ErrorCode::RekeyTooManyStale,
                                        stale_message_count
                                    ));
                                }
                                log::info!(target: "citadel", "[CBD-RKT-SKIP-LEADER] Client {} (Leader) skipping stale AliceToBob (no constructor)", self.cid);
                                continue; // Skip this stale message
                            }
                        }

                        // Validate metadata
                        if peer_metadata != metadata {
                            // Check if this is a stale message (peer is behind us by any amount)
                            // Under heavy contention (0ms delay), peers can fall multiple versions behind
                            if peer_metadata.current_version < metadata.current_version {
                                stale_message_count += 1;
                                let versions_behind =
                                    metadata.current_version - peer_metadata.current_version;
                                log::debug!(target: "citadel", "[CBD-RKT-STALE] Client {} ignoring stale AliceToBob (metadata): peer={:?}, local={:?}, versions_behind={}, stale_count={}/{}",
                                    self.cid, peer_metadata, metadata, versions_behind, stale_message_count, MAX_STALE_MESSAGES);
                                // Clean up any constructor for this stale version
                                let _ =
                                    self.constructors.lock().remove(&peer_metadata.next_version);

                                if stale_message_count >= MAX_STALE_MESSAGES {
                                    // Too many stale messages - break to resync
                                    return Err(citadel_io::error!(
                                        citadel_io::ErrorCode::RekeyTooManyStaleResync,
                                        stale_message_count,
                                        citadel_io::Dbg(peer_metadata),
                                        citadel_io::Dbg(metadata)
                                    ));
                                }
                                log::info!(target: "citadel", "[CBD-RKT-SKIP-META] Client {} skipping stale AliceToBob (metadata mismatch: peer={:?}, local={:?})", self.cid, peer_metadata, metadata);
                                continue; // Skip this stale message and wait for fresh ones
                            }
                            return Err(citadel_io::error!(
                                citadel_io::ErrorCode::RekeyMetadataMismatch,
                                "AliceToBob",
                                citadel_io::Dbg(peer_metadata),
                                citadel_io::Dbg(metadata)
                            ));
                        }

                        log::info!(target: "citadel", "[CBD-RKT-PROC-1b] Client {} validation passed, local_meta={:?}", self.cid, metadata);
                        if let Some(tag) = epoch_tag {
                            if !self.admit_epoch_round(tag, peer_metadata).await? {
                                continue;
                            }
                        }
                        let next_opts = next_opts?;
                        // Create Bob constructor
                        log::info!(target: "citadel", "[CBD-RKT-PROC-2] Client {} creating Bob constructor after validation", self.cid);
                        // Offload new_bob (KEM encapsulation) and update_sync_safe
                        log::info!(target: "citadel", "[CBD-RKT-PROC-3] Client {} calling spawn_blocking for new_bob + update_sync_safe", self.cid);
                        let status_result = citadel_io::spawn_blocking({
                            let session_crypto_state = self.session_crypto_state.clone();
                            let psks = self.psks.clone();
                            let cid = self.cid;
                            move || {
                                log::info!(target: "citadel", "[CBD-RKT-PROC-4] Client {} entered spawn_blocking thread", cid);
                                let bob_constructor =
                                    <R::Constructor as EndpointRatchetConstructor<R>>::new_bob(
                                        cid, next_opts, transfer, &psks,
                                    )
                                    .ok_or_else(|| {
                                        citadel_io::error!(
                                            citadel_io::ErrorCode::RekeyBobConstructorFailed
                                        )
                                    })?;
                                let result = session_crypto_state.update_sync_safe(bob_constructor, false);
                                log::info!(target: "citadel", "[CBD-RKT-PROC-5] Client {} update_sync_safe returned in spawn_blocking", cid);
                                result
                            }
                        })
                        .await
                        .map_err(|_| {
                            citadel_io::error!(
                                citadel_io::ErrorCode::RekeyJoinError,
                                "update_sync_safe"
                            )
                        })??;
                        log::info!(target: "citadel", "[CBD-RKT-PROC-6] Client {} update_sync_safe completed with status", self.cid);
                        status_result
                    };

                    match status {
                        KemTransferStatus::Some(transfer, _) => {
                            if let Some(tag) = epoch_tag {
                                self.record_built_epoch(tag);
                            }
                            let serialized = bincode::serialize(&transfer)
                                .map_err(|err| CryptError::rekey_update(format!("{err:?}")))?;

                            // DON'T remove constructor here - it may be needed in double-Loser scenario
                            // where initiator promotes to Leader. Constructor will be properly removed
                            // at line ~948 when processing BobToAlice.
                            // Previously: let _ = self.constructors.lock().remove(&peer_metadata.next_version);
                            let _ = self
                                .session_crypto_state
                                .update_in_progress
                                .toggle_on_if_untoggled();
                            self.set_role(RekeyRole::Loser);

                            log::info!(target: "citadel", "[CBD-RKT-PROC-7] Client {} acquiring sender lock to send BobToAlice", self.cid);

                            self.sender
                                .lock()
                                .await
                                .send(RatchetMessage::BobToAlice(
                                    serialized,
                                    RekeyRole::Loser,
                                    metadata,
                                ))
                                .await
                                .map_err(|_err| {
                                    citadel_io::error!(citadel_io::ErrorCode::RekeySinkSendError)
                                })?;

                            log::info!(
                                target: "citadel",
                                "[CBD-RKT-PROC-8] Client {} sent BobToAlice successfully, role={:?}",
                                self.cid,
                                self.role(),
                            );
                        }
                        KemTransferStatus::Contended => {
                            // The package that we received did not result in a re-key. OUR package will result in a re-key.
                            // Therefore, we will wait for the adjacent node to drive us to completion so we both have the same ratchet
                            self.set_role(RekeyRole::Leader);
                            log::info!(target: "citadel", "[CBD-RKT-CONTEND] Client {} update_sync_safe returned Contended, becoming Leader", self.cid);
                        }
                        _ => {
                            log::warn!(target:"citadel", "Client {} unexpected status for AliceToBob Transfer: {status:?}", self.cid);
                        }
                    }
                }

                Some(RatchetMessage::BobToAlice(transfer_data, sender_role, peer_metadata)) => {
                    log::debug!(target: "citadel", "Client {} received BobToAlice", self.cid);

                    // First validate metadata
                    let local_metadata = self.get_rekey_metadata();

                    // Validate metadata
                    if peer_metadata != local_metadata {
                        // Check if this is a stale BobToAlice (peer is behind us by any amount)
                        // Under heavy contention (0ms delay), peers can fall multiple versions behind
                        if peer_metadata.current_version < local_metadata.current_version {
                            stale_message_count += 1;
                            let versions_behind =
                                local_metadata.current_version - peer_metadata.current_version;
                            log::debug!(target: "citadel", "[CBD-RKT-STALE] Client {} ignoring stale BobToAlice metadata: peer={:?}, local={:?}, versions_behind={}, stale_count={}/{}",
                                self.cid, peer_metadata, local_metadata, versions_behind, stale_message_count, MAX_STALE_MESSAGES);
                            // Clean up any constructor for this stale version
                            let _ = self.constructors.lock().remove(&peer_metadata.next_version);

                            if stale_message_count >= MAX_STALE_MESSAGES {
                                // Too many stale messages - break to resync
                                return Err(citadel_io::error!(
                                    citadel_io::ErrorCode::RekeyTooManyStaleResync,
                                    stale_message_count,
                                    citadel_io::Dbg(peer_metadata),
                                    citadel_io::Dbg(local_metadata)
                                ));
                            }
                            continue; // Skip this stale message and wait for fresh ones
                        }
                        return Err(citadel_io::error!(
                            citadel_io::ErrorCode::RekeyMetadataMismatch,
                            "BobToAlice",
                            citadel_io::Dbg(peer_metadata),
                            citadel_io::Dbg(local_metadata)
                        ));
                    }

                    // Only validate role transition if we're not already in the correct role
                    let initial_role = self.role();
                    if sender_role == RekeyRole::Loser && initial_role != RekeyRole::Leader {
                        let transition = self.validate_role_transition(RekeyRole::Leader);
                        match transition {
                            RoleTransition::IdleToLeader => {
                                self.set_role(RekeyRole::Leader);
                                log::debug!(target: "citadel", "Client {} transitioning from Idle to Leader", self.cid);
                            }
                            RoleTransition::Invalid => {
                                // Double-Loser scenario: Both sides became Loser simultaneously.
                                // This happens under heavy contention when both peers send AliceToBob,
                                // both become Loser, and both send BobToAlice to each other.
                                // Use local_is_initiator as tiebreaker to break the symmetry.
                                if initial_role == RekeyRole::Loser {
                                    if self.session_crypto_state.local_is_initiator() {
                                        // Initiator wins the tiebreak - promote to Leader and process
                                        self.set_role(RekeyRole::Leader);
                                        log::debug!(target: "citadel", "[CBD-RKT-DOUBLE-LOSER] Client {} (initiator) promoting to Leader to break deadlock",
                                            self.cid);
                                        // Fall through to process the BobToAlice
                                    } else {
                                        // Non-initiator yields - skip and wait for peer to become Leader
                                        stale_message_count += 1;
                                        log::debug!(target: "citadel", "[CBD-RKT-DOUBLE-LOSER] Client {} (non-initiator) yielding, stale_count={}/{}",
                                            self.cid, stale_message_count, MAX_STALE_MESSAGES);
                                        if stale_message_count >= MAX_STALE_MESSAGES {
                                            return Err(citadel_io::error!(
                                                citadel_io::ErrorCode::RekeyTooManyDoubleLoser,
                                                stale_message_count
                                            ));
                                        }
                                        continue; // Skip this message, peer will become Leader
                                    }
                                } else {
                                    log::warn!(target: "citadel", "Invalid role transition from {initial_role:?} to Leader");
                                    return Err(citadel_io::error!(
                                        citadel_io::ErrorCode::RekeyInvalidRoleTransition,
                                        citadel_io::Dbg(initial_role)
                                    ));
                                }
                            }
                            _ => {}
                        }
                    }

                    // Verify we're in a valid state to process the message
                    if self.role() == RekeyRole::Loser {
                        // Double-Loser scenario: We're Loser and received a BobToAlice.
                        // This is a contention scenario where both sides became Loser.
                        // Use local_is_initiator as tiebreaker to break the symmetry.
                        if self.session_crypto_state.local_is_initiator() {
                            // Initiator wins - promote to Leader and continue processing
                            self.set_role(RekeyRole::Leader);
                            log::debug!(target: "citadel", "[CBD-RKT-DOUBLE-LOSER] Client {} (initiator) promoting to Leader (secondary check)",
                                self.cid);
                            // Fall through to process the BobToAlice
                        } else {
                            // Non-initiator yields
                            stale_message_count += 1;
                            log::debug!(target: "citadel", "[CBD-RKT-DOUBLE-LOSER] Client {} (non-initiator) yielding (secondary check), stale_count={}/{}",
                                self.cid, stale_message_count, MAX_STALE_MESSAGES);
                            if stale_message_count >= MAX_STALE_MESSAGES {
                                return Err(citadel_io::error!(
                                    citadel_io::ErrorCode::RekeyTooManyLoserBobToAlice,
                                    stale_message_count
                                ));
                            }
                            continue; // Skip this message, peer will become Leader
                        }
                    }

                    // Check if we have a constructor for this BobToAlice message.
                    // If we're Leader and don't have one, this is likely a stale message from
                    // a superseded simultaneous rekey (similar to AliceToBob stale detection).
                    let has_constructor = self
                        .constructors
                        .lock()
                        .contains_key(&peer_metadata.next_version);

                    if !has_constructor && self.role() == RekeyRole::Leader {
                        stale_message_count += 1;
                        log::debug!(target: "citadel", "[CBD-RKT-STALE] Client {} (Leader) ignoring BobToAlice with no constructor (from superseded simultaneous rekey): next_version={}, stale_count={}/{}",
                            self.cid, peer_metadata.next_version, stale_message_count, MAX_STALE_MESSAGES);

                        if stale_message_count >= MAX_STALE_MESSAGES {
                            return Err(citadel_io::error!(
                                citadel_io::ErrorCode::RekeyTooManyStale,
                                stale_message_count
                            ));
                        }
                        continue; // Skip this stale message
                    }

                    // Now process the transfer data
                    let mut constructor =
                        { self.constructors.lock().remove(&peer_metadata.next_version) };
                    let staged_epoch = self.epochs.unstage(peer_metadata.next_version);
                    if let Some(mut alice_constructor) = constructor.take() {
                        let transfer =
                            citadel_io::decode::deserialize(&transfer_data).map_err(|e| {
                                CryptError::rekey_update(format!(
                                    "Failed to deserialize transfer: {e}"
                                ))
                            })?;

                        // Offload stage1_alice (KEM decapsulation) and update_sync_safe
                        let status = citadel_io::spawn_blocking({
                            let session_crypto_state = self.session_crypto_state.clone();
                            let psks = self.psks.clone();
                            move || {
                                alice_constructor.stage1_alice(transfer, &psks)?;
                                session_crypto_state.update_sync_safe(alice_constructor, true)
                            }
                        })
                        .await
                        .map_err(|_| {
                            citadel_io::error!(
                                citadel_io::ErrorCode::RekeyJoinError,
                                "update_sync_safe"
                            )
                        })??;

                        let truncation_required = status.requires_truncation();

                        // CBD: Version snapshot after BobToAlice processing
                        let after_latest = self.session_crypto_state.latest_usable_version();
                        let after_earliest = self
                            .session_crypto_state
                            .toolset()
                            .read()
                            .get_oldest_ratchet_version();
                        log::info!(target: "citadel", "[CBD-RKT-VERSION] Client {} after BobToAlice: earliest={}, latest={}, truncation_required={:?}, role={:?}",
                            self.cid, after_earliest, after_latest, truncation_required, self.role());

                        let expected_status = matches!(
                            status,
                            KemTransferStatus::StatusNoTransfer(..) | KemTransferStatus::Contended
                        );

                        if expected_status {
                            if let Some(tag) = staged_epoch {
                                self.record_built_epoch(tag);
                            }
                            if let Some(version_to_truncate) = truncation_required {
                                {
                                    self.session_crypto_state
                                        .deregister_oldest_ratchet(version_to_truncate)?;
                                }

                                self.sender
                                    .lock()
                                    .await
                                    .send(RatchetMessage::Truncate(version_to_truncate))
                                    .await
                                    .map_err(|_err| {
                                        citadel_io::error!(
                                            citadel_io::ErrorCode::RekeySinkSendError
                                        )
                                    })?;
                                // We need to wait to be marked as complete
                            } else {
                                // Send LoserCanFinish to Bob so he can finish
                                self.sender
                                    .lock()
                                    .await
                                    .send(RatchetMessage::LoserCanFinish)
                                    .await
                                    .map_err(|_err| {
                                        citadel_io::error!(
                                            citadel_io::ErrorCode::RekeySinkSendError
                                        )
                                    })?;
                            }
                        } else {
                            log::warn!(target:"citadel", "Client {} unexpected status as Leader: {status:?}", self.cid);
                        }
                    } else {
                        return Err(citadel_io::error!(
                            citadel_io::ErrorCode::RekeyNoConstructorForBobToAlice,
                            peer_metadata.next_version
                        ));
                    }
                }

                Some(RatchetMessage::Truncate(version_to_truncate)) => {
                    // CBD: Truncate pre-snapshot
                    let pre_latest = self.session_crypto_state.latest_usable_version();
                    let pre_earliest = self
                        .session_crypto_state
                        .toolset()
                        .read()
                        .get_oldest_ratchet_version();
                    log::info!(target: "citadel", "[CBD-RKT-TRUNCATE] Client {} BEFORE truncate: earliest={}, latest={}, requested_truncate={}",
                        self.cid, pre_earliest, pre_latest, version_to_truncate);
                    let role = self.role();
                    // Allow Loser if contention, or Idle if no contention
                    log::debug!(target: "citadel", "Client {} received Truncate", self.cid);
                    if role != RekeyRole::Loser {
                        return Err(citadel_io::error!(
                            citadel_io::ErrorCode::RekeyUnexpectedTruncate,
                            citadel_io::Dbg(role)
                        ));
                    }

                    let latest_version = {
                        let container = &self.session_crypto_state;
                        container.deregister_oldest_ratchet(version_to_truncate)?;
                        container.post_alice_stage1_or_post_stage1_bob();
                        container.sync_declared_version();
                        container.latest_usable_version()
                    };

                    completed_as_loser = true;

                    // CBD: Truncate post-snapshot
                    let post_latest = self.session_crypto_state.latest_usable_version();
                    let post_earliest = self
                        .session_crypto_state
                        .toolset()
                        .read()
                        .get_oldest_ratchet_version();
                    log::info!(target: "citadel", "[CBD-RKT-TRUNCATE] Client {} AFTER truncate: earliest={}, latest={}, role={:?}",
                        self.cid, post_earliest, post_latest, self.role());

                    // Clean up any unused Alice constructor that was created during simultaneous rekey
                    // but was superseded when we became Loser. The Leader's rekey won, so our Alice
                    // constructor (for next_version = latest_version + 1) should be removed to prevent
                    // it from being used in future rekey attempts after this round completes.
                    let unused_constructor_version = latest_version + 1;
                    if let Some(_removed) =
                        self.constructors.lock().remove(&unused_constructor_version)
                    {
                        log::debug!(target: "citadel", "[CBD-RKT-TRUNCATE] Client {} removed unused Alice constructor for version {}",
                            self.cid, unused_constructor_version);
                    }

                    self.sender
                        .lock()
                        .await
                        .send(RatchetMessage::LeaderCanFinish {
                            version: latest_version,
                        })
                        .await
                        .map_err(|_err| {
                            citadel_io::error!(citadel_io::ErrorCode::RekeySinkSendError)
                        })?;
                    break;
                }

                Some(RatchetMessage::LoserCanFinish) => {
                    // Allow Loser if contention, or Idle if no contention
                    let role = self.role();
                    if role != RekeyRole::Loser {
                        return Err(citadel_io::error!(
                            citadel_io::ErrorCode::RekeyUnexpectedLoserCanFinish,
                            citadel_io::Dbg(role)
                        ));
                    }

                    log::debug!(target: "citadel", "Client {} received LoserCanFinish", self.cid);

                    // CBD: Version snapshot before LoserCanFinish processing
                    let pre_latest = self.session_crypto_state.latest_usable_version();
                    let pre_earliest = self
                        .session_crypto_state
                        .toolset()
                        .read()
                        .get_oldest_ratchet_version();
                    log::info!(target: "citadel", "[CBD-RKT-VERSION] Client {} BEFORE LoserCanFinish: earliest={}, latest={}, role={:?}",
                        self.cid, pre_earliest, pre_latest, self.role());

                    let latest_version = {
                        let container = &self.session_crypto_state;
                        container.post_alice_stage1_or_post_stage1_bob();
                        container.sync_declared_version();
                        container.latest_usable_version()
                    };

                    completed_as_loser = true;

                    // CBD: Version snapshot after LoserCanFinish processing
                    let post_latest = self.session_crypto_state.latest_usable_version();
                    let post_earliest = self
                        .session_crypto_state
                        .toolset()
                        .read()
                        .get_oldest_ratchet_version();
                    log::info!(target: "citadel", "[CBD-RKT-VERSION] Client {} AFTER LoserCanFinish: earliest={}, latest={}, version_sent={}, role={:?}",
                        self.cid, post_earliest, post_latest, latest_version, self.role());

                    // Clean up any unused Alice constructor that was created during simultaneous rekey
                    // Similar to Truncate path - if we became Loser, our Alice constructor is unused.
                    let unused_constructor_version = latest_version + 1;
                    if let Some(_removed) =
                        self.constructors.lock().remove(&unused_constructor_version)
                    {
                        log::debug!(target: "citadel", "[CBD-RKT-LOSER] Client {} removed unused Alice constructor for version {}",
                            self.cid, unused_constructor_version);
                    }

                    // Send a LeaderCanFinish to unlock them
                    self.sender
                        .lock()
                        .await
                        .send(RatchetMessage::LeaderCanFinish {
                            version: latest_version,
                        })
                        .await
                        .map_err(|_err| {
                            citadel_io::error!(citadel_io::ErrorCode::RekeySinkSendError)
                        })?;
                    break;
                }

                Some(RatchetMessage::LeaderCanFinish { version }) => {
                    log::debug!(
                        "Client {} received LeaderCanFinish w/ version = {version}",
                        self.cid
                    );

                    // First handle role transition if needed
                    let initial_role = self.role();
                    if initial_role == RekeyRole::Idle {
                        let transition = self.validate_role_transition(RekeyRole::Leader);
                        match transition {
                            RoleTransition::IdleToLeader => {
                                self.set_role(RekeyRole::Leader);
                                log::debug!(target: "citadel", "Client {} transitioning from Idle to Leader", self.cid);
                            }
                            RoleTransition::Invalid => {
                                log::warn!(target: "citadel", "Invalid role transition from {initial_role:?} to Leader");
                                return Err(citadel_io::error!(
                                    citadel_io::ErrorCode::RekeyInvalidRoleTransition,
                                    citadel_io::Dbg(initial_role)
                                ));
                            }
                            _ => {}
                        }
                    }

                    // Verify we're in a valid role
                    let role = self.role();
                    if role != RekeyRole::Leader {
                        return Err(citadel_io::error!(
                            citadel_io::ErrorCode::RekeyUnexpectedLeaderCanFinish,
                            citadel_io::Dbg(role)
                        ));
                    }

                    // CBD: Version snapshot before LeaderCanFinish processing
                    let pre_latest = self.session_crypto_state.latest_usable_version();
                    let pre_earliest = self
                        .session_crypto_state
                        .toolset()
                        .read()
                        .get_oldest_ratchet_version();
                    log::info!(target: "citadel", "[CBD-RKT-VERSION] Client {} BEFORE LeaderCanFinish: earliest={}, latest={}, peer_version={}, role={:?}",
                        self.cid, pre_earliest, pre_latest, version, self.role());

                    // Apply the update
                    let container = &self.session_crypto_state;
                    container.post_alice_stage1_or_post_stage1_bob();
                    container.sync_declared_version();
                    let latest_declared_version = container.latest_usable_version();

                    // CBD: Version snapshot after LeaderCanFinish processing
                    log::info!(target: "citadel", "[CBD-RKT-VERSION] Client {} AFTER LeaderCanFinish: latest_declared={}, peer_version={}, role={:?}",
                        self.cid, latest_declared_version, version, self.role());

                    // Validate that we're in sync with the peer
                    if latest_declared_version != version {
                        log::warn!(target: "citadel", "Client {} version mismatch in LeaderCanFinish. Local: {}, Peer: {}", 
                            self.cid, latest_declared_version, version);
                        return Err(citadel_io::error!(
                            citadel_io::ErrorCode::RekeyLeaderCanFinishVersionMismatch,
                            latest_declared_version,
                            version
                        ));
                    }

                    completed_as_leader = true;
                    break;
                }

                Some(RatchetMessage::JustMessage(message)) => {
                    // If we receive a message, just forward it to the attached payload stream
                    if self.attached_payload_tx.send(message).is_err() {
                        log::warn!(target:"citadel", "Attached payload send error");
                    }
                }

                Some(RatchetMessage::EpochRefused {
                    metadata: peer_metadata,
                    epoch,
                }) => {
                    if self.on_epoch_refused(peer_metadata, epoch) {
                        return Err(citadel_io::error!(
                            citadel_io::ErrorCode::KeyEpochRefused,
                            citadel_io::Dbg(epoch)
                        ));
                    }
                }

                Some(RatchetMessage::EpochAliceToBob { .. }) => {
                    unreachable!("split_epoch_round turns every EpochAliceToBob into an AliceToBob")
                }

                None => {
                    return Err(citadel_io::error!(
                        citadel_io::ErrorCode::RekeyUnexpectedEndOfStream
                    ));
                }
            }
        }

        let latest_ratchet = self.get_ratchet(None).unwrap();
        log::debug!(
            target: "citadel",
            "Client {} completed re-key. Alice: {}, Bob: {}. Final version: {}. Final Declared Version: {}. Is initiator: {}",
            self.cid,
            completed_as_leader,
            completed_as_loser,
            latest_ratchet.version(),
            self.session_crypto_state.latest_usable_version(),
            is_initiator
        );

        log::debug!(target: "citadel", "*** Client {} rekey completed ***", self.cid);

        // Clear constructors for versions <= the just-completed version
        // Keep constructors for future versions that may have been created by concurrent trigger_rekey() calls
        let completed_version = latest_ratchet.version();
        self.constructors
            .lock()
            .retain(|&version, _| version > completed_version);
        log::trace!(target: "citadel", "Client {} cleared constructors for versions <= {}", self.cid, completed_version);

        // Reset role to Idle to allow future rekeys
        self.set_role(RekeyRole::Idle);

        // Disarm the guard since we're completing successfully.
        // The explicit toggle_off() below handles the reset.
        toggle_guard.disarm();

        // Ensure update_in_progress is reset
        self.session_crypto_state.update_in_progress.toggle_off();

        Ok(latest_ratchet)
    }

    pub fn take_payload_rx(&self) -> Option<UnboundedReceiver<P>> {
        self.attached_payload_rx.lock().take()
    }

    pub fn take_on_rekey_finished_event_listener(&self) -> Option<UnboundedReceiver<Option<R>>> {
        self.rekey_done_notifier.lock().take()
    }

    pub fn session_crypto_state(&self) -> &PeerSessionCrypto<R> {
        &self.session_crypto_state
    }

    pub fn get_ratchet(&self, version: Option<u32>) -> Option<R> {
        self.session_crypto_state.get_ratchet(version)
    }

    pub fn local_is_initiator(&self) -> bool {
        self.session_crypto_state.local_is_initiator()
    }

    pub fn role(&self) -> RekeyRole {
        self.role.load(Ordering::Relaxed)
    }

    fn set_role(&self, role: RekeyRole) {
        log::trace!(target: "citadel", "Client {} changing role from {:?} to {:?}", self.cid, self.role(), role);
        self.role.store(role, Ordering::SeqCst);
    }

    /// Shuts down the rekey
    pub fn shutdown(&self) -> Option<()> {
        log::warn!(target: "citadel", "[SHUTDOWN TRIGGER] Client {} shutting down rekey", self.cid);
        let _ = self.shutdown_tx.lock().take()?.send(());
        Some(())
    }

    pub fn state(&self) -> RekeyState {
        self.state.load(Ordering::Relaxed)
    }

    /// Resolves once the rekey process has ended for good: after [`Self::shutdown`], or when
    /// the stream it reads from ends. Nothing rekeys on this manager afterwards.
    pub async fn until_halted(&self) {
        loop {
            let halted = self.halted.notified();
            tokio::pin!(halted);
            // Registered before the check, so a halt between the check and the await wakes it.
            let _ = halted.as_mut().enable();
            if self.state.load(Ordering::SeqCst) == RekeyState::Halted {
                return;
            }
            halted.await;
        }
    }

    fn set_state(&self, state: RekeyState) {
        self.state.store(state, Ordering::Relaxed);
    }

    fn validate_role_transition(&self, new_role: RekeyRole) -> RoleTransition {
        match (self.role(), new_role) {
            (RekeyRole::Idle, RekeyRole::Leader) => RoleTransition::IdleToLeader,
            (RekeyRole::Idle, RekeyRole::Loser) => RoleTransition::IdleToLoser,
            (RekeyRole::Leader, RekeyRole::Idle) => RoleTransition::LeaderToIdle,
            (RekeyRole::Loser, RekeyRole::Idle) => RoleTransition::LoserToIdle,
            _ => RoleTransition::Invalid,
        }
    }

    /// The rekey this side declared and has not concluded, identified by the
    /// declared version and when it was declared.
    fn outstanding_declaration(&self) -> Option<(u32, u64)> {
        let declared = self.session_crypto_state.declared_next_version();
        (declared > self.session_crypto_state.latest_usable_version()).then(|| {
            (
                declared,
                self.declared_version_set_at.load(Ordering::Relaxed),
            )
        })
    }

    fn get_rekey_metadata(&self) -> RekeyMetadata {
        // Use latest_usable_version only - declared_next_version is used
        // at trigger_rekey() entry to prevent overlapping rekeys
        let latest_usable_version = self.session_crypto_state.latest_usable_version();
        RekeyMetadata {
            current_version: latest_usable_version,
            next_version: latest_usable_version + 1,
        }
    }
}

#[cfg(test)]
#[path = "ratchet_manager_hygiene_tests.rs"]
mod hygiene_tests;

#[cfg(test)]
pub(crate) mod tests {
    pub use crate::endpoint_crypto_container::{EndpointRatchetConstructor, PeerSessionCrypto};
    pub use crate::prelude::Toolset;
    pub use crate::ratchets::ratchet_manager::{
        RatchetManager, RatchetManagerSink, RatchetManagerStream,
    };
    pub use crate::ratchets::stacked::ratchet::StackedRatchet;
    pub use crate::ratchets::Ratchet;
    pub use citadel_io::tokio;
    pub use citadel_pqcrypto::constructor_opts::ConstructorOpts;
    pub use citadel_types::prelude::{EncryptionAlgorithm, KemAlgorithm, SecurityLevel};
    pub use rstest::rstest;
    pub use std::time::Duration;

    use super::AttachedPayload;

    pub const ALICE_CID: u64 = 10;
    pub const BOB_CID: u64 = 20;
    pub const TEST_PSKS: &[&[u8]] = &[b"test_psk_1", b"test_psk_2"];
    pub const START_VERSION: u32 = 0;

    pub fn gen<R: Ratchet, T: AsRef<[u8]>>(
        version: u32,
        opts: Vec<ConstructorOpts>,
        psks: &[T],
    ) -> (R, R) {
        let mut cx_alice = R::Constructor::new_alice(opts.clone(), ALICE_CID, version).unwrap();
        let mut cx_bob =
            R::Constructor::new_bob(BOB_CID, opts, cx_alice.stage0_alice().unwrap(), psks).unwrap();
        cx_alice
            .stage1_alice(cx_bob.stage0_bob().unwrap(), psks)
            .unwrap();

        (cx_alice.finish().unwrap(), cx_bob.finish().unwrap())
    }

    pub fn setup_endpoint_containers<R: Ratchet>(
        security_level: SecurityLevel,
        enx: EncryptionAlgorithm,
        kem: KemAlgorithm,
    ) -> (PeerSessionCrypto<R>, PeerSessionCrypto<R>) {
        let opts = ConstructorOpts::new_vec_init(enx + kem, security_level);
        let (hr_alice, hr_bob) = gen::<R, _>(START_VERSION, opts, TEST_PSKS);
        assert_eq!(hr_alice.version(), START_VERSION);
        assert_eq!(hr_bob.version(), START_VERSION);
        assert_eq!(hr_alice.get_cid(), ALICE_CID);
        assert_eq!(hr_bob.get_cid(), BOB_CID);
        let alice_container = PeerSessionCrypto::new(Toolset::new(ALICE_CID, hr_alice), true);
        let bob_container = PeerSessionCrypto::new(Toolset::new(BOB_CID, hr_bob), false);
        (alice_container, bob_container)
    }

    pub type TestRatchetManager<R, P> = RatchetManager<
        Box<dyn RatchetManagerSink<P, Error = futures::channel::mpsc::SendError>>,
        Box<dyn RatchetManagerStream<P>>,
        R,
        P,
    >;

    pub fn create_ratchet_managers<R: Ratchet, P: AttachedPayload>(
    ) -> (TestRatchetManager<R, P>, TestRatchetManager<R, P>) {
        let security_level = SecurityLevel::Standard;

        let (alice_container, bob_container) = setup_endpoint_containers::<R>(
            security_level,
            EncryptionAlgorithm::AES_GCM_256,
            KemAlgorithm::MlKem768Fips203,
        );

        let (tx_alice, rx_bob) = futures::channel::mpsc::unbounded();
        let (tx_bob, rx_alice) = futures::channel::mpsc::unbounded();

        let alice_manager = RatchetManager::new(
            Box::new(tx_alice)
                as Box<dyn RatchetManagerSink<P, Error = futures::channel::mpsc::SendError>>,
            Box::new(rx_alice) as Box<dyn RatchetManagerStream<P>>,
            alice_container,
            TEST_PSKS,
        );
        let bob_manager = RatchetManager::new(
            Box::new(tx_bob)
                as Box<dyn RatchetManagerSink<P, Error = futures::channel::mpsc::SendError>>,
            Box::new(rx_bob) as Box<dyn RatchetManagerStream<P>>,
            bob_container,
            TEST_PSKS,
        );
        (alice_manager, bob_manager)
    }

    pub fn pre_round_assertions<R: Ratchet>(
        alice_container: &PeerSessionCrypto<R>,
        alice_cid: u64,
        bob_container: &PeerSessionCrypto<R>,
        bob_cid: u64,
    ) -> (u32, u32) {
        assert_eq!(
            alice_container.get_ratchet(None).unwrap().get_cid(),
            alice_cid
        );
        assert_eq!(bob_container.get_ratchet(None).unwrap().get_cid(), bob_cid);

        let start_version = alice_container
            .toolset()
            .read()
            .get_most_recent_ratchet_version();
        let new_version = start_version + 1;
        let new_version_bob = bob_container
            .toolset()
            .read()
            .get_most_recent_ratchet_version()
            + 1;
        assert_eq!(new_version, new_version_bob);
        (start_version, new_version)
    }

    pub async fn run_round_racy<
        S: RatchetManagerSink<P>,
        I: RatchetManagerStream<P>,
        R: Ratchet,
        P: AttachedPayload,
    >(
        container_0: RatchetManager<S, I, R, P>,
        container_1: RatchetManager<S, I, R, P>,
        container_0_delay: Option<Duration>,
    ) {
        let cid_0 = container_0.cid;
        let cid_1 = container_1.cid;

        let (start_version, _) = pre_round_assertions(
            &container_0.session_crypto_state,
            cid_0,
            &container_1.session_crypto_state,
            cid_1,
        );
        log::debug!(target: "citadel", "Start version for test round: {start_version}");

        let task = |container: RatchetManager<S, I, R, P>, delay: Option<Duration>| async move {
            if let Some(delay) = delay {
                tokio::time::sleep(delay).await;
            }
            let res = container.trigger_rekey(true).await;
            log::debug!(target: "citadel", "*** [FINISHED] Client {} rekey result: {res:?}", container.cid);
            res
        };

        let container_0_task = task(container_0.clone(), container_0_delay);
        let container_1_task = task(container_1.clone(), None);

        // Add timeout to catch deadlocks
        // Increased to 60s to accommodate slow CI runners (especially macOS) with coverage
        // instrumentation overhead and the MAX_STALE_MESSAGES threshold processing time
        let timeout = tokio::time::sleep(Duration::from_secs(60));
        tokio::pin!(timeout);

        tokio::select! {
            _ = &mut timeout => {
                log::error!(target: "citadel", "Rekey round timed out after 60 seconds");
                let _ = container_0.shutdown();
                let _ = container_1.shutdown();
                panic!("Rekey round timed out - possible deadlock");
            }
            res = async { tokio::join!(container_0_task, container_1_task) } => {
                match res {
                    (Ok(_), Ok(_)) => {
                        // Both succeeded, verify final state
                        let latest_0 = container_0.session_crypto_state.latest_usable_version();
                        let latest_1 = container_1.session_crypto_state.latest_usable_version();

                        assert_eq!(latest_0, latest_1, "Version mismatch after rekey. Container 0: {latest_0}, Container 1: {latest_1}");

                        // Matching version NUMBERS are not matching ratchets.
                        //
                        // This assertion used to stop at the line above, which
                        // compares two integers. Under contention the
                        // Double-Loser tiebreak promotes one side mid-flight
                        // (see the RoleTransition::Invalid arm), and the
                        // concern is that both sides can commit DIFFERENT
                        // ratchet material at the SAME version -- at which
                        // point the integer check passes, `trigger_rekey`
                        // returns Ok, and the channel is silently and
                        // permanently unusable while every log line says the
                        // rekey succeeded.
                        //
                        // The only honest check is whether the two ratchets
                        // still agree, so encrypt with one and decrypt with the
                        // other. The helper for it already existed in this
                        // module and was never called from the contention
                        // rounds.
                        assert_ratchets_agree(
                            &container_0.session_crypto_state,
                            &container_1.session_crypto_state,
                            latest_0,
                        );

                        // In contention scenarios with zero delay, both peers might return Ok()
                        // without actually completing a rekey. This is expected behavior.
                        // We should see progress in at least some rounds.
                        if latest_0 == start_version {
                            log::warn!(target: "citadel", "No version increase in this round (likely due to contention). Start: {start_version}, Current: {latest_0}");
                        }

                        // Reset roles to idle
                        container_0.set_role(super::RekeyRole::Idle);
                        container_1.set_role(super::RekeyRole::Idle);
                    }
                    (Err(e1), Err(e2)) => {
                        panic!("Both containers failed. Error 1: {e1:?}, Error 2: {e2:?}");
                    }
                    (Err(e), Ok(_)) => {
                        panic!("Container 0 failed: {e:?}");
                    }
                    (Ok(_), Err(e)) => {
                        panic!("Container 1 failed: {e:?}");
                    }
                }
            }
        }
    }

    pub async fn run_round_one_node_only<
        S: RatchetManagerSink<P>,
        I: RatchetManagerStream<P>,
        R: Ratchet,
        P: AttachedPayload,
    >(
        container_0: RatchetManager<S, I, R, P>,
        container_1: RatchetManager<S, I, R, P>,
    ) {
        let cid_0 = container_0.cid;
        let cid_1 = container_1.cid;

        let (_start_version, _next_version) = pre_round_assertions(
            &container_0.session_crypto_state,
            cid_0,
            &container_1.session_crypto_state,
            cid_1,
        );

        let task = |container: RatchetManager<S, I, R, P>, skip: bool| async move {
            if skip {
                return Ok(());
            }
            let res = container.trigger_rekey(true).await;
            log::debug!(target: "citadel", "*** [FINISHED] Client {} rekey result: {res:?}", container.cid);
            res
        };

        // Randomly assign a delay to Alice or Bob, if applicable
        let (alice_skips, bob_skips) = {
            if rand::random::<usize>().is_multiple_of(2) {
                (true, false)
            } else {
                (false, true)
            }
        };

        // Spawn Alice's task
        let alice_handle = tokio::spawn(task(container_0.clone(), alice_skips));

        // Spawn Bob's task
        let bob_handle = tokio::spawn(task(container_1.clone(), bob_skips));

        // Wait for both tasks to complete
        let (alice_result, bob_result) = tokio::join!(alice_handle, bob_handle);

        // Update original containers with final state
        alice_result.unwrap().unwrap();
        bob_result.unwrap().unwrap();

        post_checks(&container_0, &container_1);
    }

    /// Do these two peers still hold the SAME ratchet?
    ///
    /// Encrypts with one and decrypts with the other, which is the only
    /// property that matters and the one a version comparison cannot see. A
    /// failure here means the two sides committed divergent material at the
    /// same version -- the channel is dead, and every completion check in the
    /// manager, all of which compare integers, reported success.
    pub fn assert_ratchets_agree<R: Ratchet>(
        container_0: &PeerSessionCrypto<R>,
        container_1: &PeerSessionCrypto<R>,
        version: u32,
    ) {
        let probe = b"do we still share a ratchet?";
        let zero = container_0
            .get_ratchet(None)
            .expect("container 0 has no usable ratchet");
        let one = container_1
            .get_ratchet(None)
            .expect("container 1 has no usable ratchet");

        let sealed = zero
            .encrypt(probe)
            .expect("container 0 could not encrypt at all");
        let opened = one.decrypt(&sealed).unwrap_or_else(|err| {
            panic!(
                "DIVERGENT RATCHETS at version {version}: container 1 cannot decrypt what \
                 container 0 encrypted ({err:?}). Both report the same version, so every \
                 integer-comparing completion check called this rekey a success."
            )
        });
        assert_eq!(
            opened,
            probe.to_vec(),
            "ratchets at version {version} decrypt to different plaintext"
        );

        // And the other direction: a one-way check would miss a divergence
        // that happens to leave container 1 able to read container 0.
        let sealed_back = one
            .encrypt(probe)
            .expect("container 1 could not encrypt at all");
        let opened_back = zero.decrypt(&sealed_back).unwrap_or_else(|err| {
            panic!(
                "DIVERGENT RATCHETS at version {version}: container 0 cannot decrypt what \
                 container 1 encrypted ({err:?})."
            )
        });
        assert_eq!(opened_back, probe.to_vec());
    }

    pub fn ratchet_encrypt_decrypt_test<R: Ratchet>(
        container_0: &PeerSessionCrypto<R>,
        cid_0: u64,
        container_1: &PeerSessionCrypto<R>,
        cid_1: u64,
        expected_version: u32,
    ) {
        let test_message = b"Hello, World!";
        let alice_ratchet = container_0.get_ratchet(None).unwrap();
        assert_eq!(alice_ratchet.version(), expected_version);
        assert_eq!(alice_ratchet.get_cid(), cid_0);
        let encrypted = alice_ratchet.encrypt(test_message).unwrap();

        let bob_ratchet = container_1.get_ratchet(None).unwrap();
        assert_eq!(bob_ratchet.version(), expected_version);
        assert_eq!(bob_ratchet.get_cid(), cid_1);
        let decrypted = bob_ratchet.decrypt(&encrypted).unwrap();
        assert_eq!(test_message.to_vec(), decrypted);
    }

    pub fn post_checks<
        S: RatchetManagerSink<P>,
        I: RatchetManagerStream<P>,
        R: Ratchet,
        P: AttachedPayload,
    >(
        container_0: &RatchetManager<S, I, R, P>,
        container_1: &RatchetManager<S, I, R, P>,
    ) {
        // Verify final state
        let cid_0 = container_0.cid;
        let cid_1 = container_1.cid;
        let alice_declared_latest_version =
            container_0.session_crypto_state.latest_usable_version();
        let bob_declared_latest_version = container_1.session_crypto_state.latest_usable_version();
        assert_eq!(alice_declared_latest_version, bob_declared_latest_version);
        let alice_ratchet = container_0.get_ratchet(None).unwrap();
        let bob_ratchet = container_1.get_ratchet(None).unwrap();
        assert_eq!(alice_ratchet.version(), bob_ratchet.version());

        let alice_ratchet_version = alice_ratchet.version();

        ratchet_encrypt_decrypt_test(
            &container_0.session_crypto_state,
            cid_0,
            &container_1.session_crypto_state,
            cid_1,
            alice_ratchet_version,
        );
    }

    #[rstest]
    #[timeout(std::time::Duration::from_secs(60))]
    #[cfg_attr(not(target_family = "wasm"), tokio::test(flavor = "multi_thread"))]
    #[cfg_attr(target_family = "wasm", tokio::test(flavor = "current_thread"))]
    async fn test_ratchet_manager_racy_contentious() {
        citadel_logging::setup_log();
        let (alice_manager, bob_manager) = create_ratchet_managers::<StackedRatchet, ()>();
        // Reduce rounds in coverage mode due to 2-5x instrumentation overhead
        #[cfg(coverage)]
        const ROUNDS: usize = 20;
        #[cfg(not(coverage))]
        const ROUNDS: usize = 100;
        for _ in 0..ROUNDS {
            run_round_racy(alice_manager.clone(), bob_manager.clone(), None).await;
        }

        let final_version = alice_manager.session_crypto_state.latest_usable_version();
        assert_eq!(
            final_version,
            bob_manager.session_crypto_state.latest_usable_version(),
            "Alice and Bob should have the same version"
        );

        // In highly contentious scenarios, not all rounds may result in a version increment
        // due to contention resolution. We should see at least some progress.
        assert!(
            final_version > 0,
            "Expected at least some rekeys to succeed, but version is still 0"
        );

        if final_version < ROUNDS as u32 {
            log::warn!(
                target: "citadel",
                "Due to contention, only {final_version} out of {ROUNDS} rekey attempts succeeded"
            );
        }
    }

    #[rstest]
    #[timeout(std::time::Duration::from_secs(360))]
    #[cfg_attr(not(target_family = "wasm"), tokio::test(flavor = "multi_thread"))]
    #[cfg_attr(target_family = "wasm", tokio::test(flavor = "current_thread"))]
    async fn test_ratchet_manager_racy_with_random_start_lag(
        // Tests various levels of contention from extreme (0ms) to minimal (500ms).
        // ToggleGuard ensures toggle reset on error paths, and notification race fix
        // uses timeout + version check to prevent indefinite blocking.
        // sync_declared_version fix ensures declared_next_version is reset on error.
        #[values(0, 1, 10, 100, 500)] min_delay: u64,
    ) {
        citadel_logging::setup_log();
        let (alice_manager, bob_manager) = create_ratchet_managers::<StackedRatchet, ()>();
        // Reduce rounds in coverage mode due to 2-5x instrumentation overhead
        #[cfg(coverage)]
        const ROUNDS: usize = 20;
        #[cfg(not(coverage))]
        const ROUNDS: usize = 100;
        for _ in 0..ROUNDS {
            let delay = rand::random::<u64>() % 5;
            let delay = Duration::from_millis(min_delay + delay);
            run_round_racy(alice_manager.clone(), bob_manager.clone(), Some(delay)).await;
        }

        // Verify that peers are in sync and made progress
        let final_version = alice_manager.session_crypto_state.latest_usable_version();
        assert_eq!(
            final_version,
            bob_manager.session_crypto_state.latest_usable_version(),
            "Alice and Bob should have the same version"
        );

        // With random delays, we should see significant progress
        // Expect at least 50% of rounds to result in successful rekeys
        let expected_min_progress = ROUNDS / 2;
        assert!(
            final_version >= expected_min_progress as u32,
            "Expected at least {expected_min_progress} successful rekeys out of {ROUNDS}, but only got {final_version}"
        );

        log::info!(
            target: "citadel",
            "Test completed with {final_version} successful rekeys out of {ROUNDS} attempts (min_delay: {min_delay}ms)"
        );
    }

    /// A caller waiting on a rekey must be woken when the rekey process ends,
    /// rather than waiting for a completion that can no longer arrive.
    ///
    /// This is the shape of the reconnection-suite timeouts. Those tests
    /// disconnect one side's C2S link, which tears the session down while a
    /// rekey is in flight; shutdown() ends the rekey process, and the triggering
    /// side sits in trigger_rekey's wait loop -- which treats a wait timeout as
    /// "the rekey might still complete" and loops again -- until the outer 240s
    /// test budget fires. Here the peer is shut down first so no BobToAlice can
    /// ever arrive, which parks Alice in exactly that loop deterministically.
    ///
    /// The assertion is that the call *returns*, not that it succeeds: an error
    /// is the correct outcome, and an Ok would be fine too if the rekey happened
    /// to land first. Waiting forever is the defect.
    #[rstest]
    #[timeout(std::time::Duration::from_secs(60))]
    #[cfg_attr(not(target_family = "wasm"), tokio::test(flavor = "multi_thread"))]
    #[cfg_attr(target_family = "wasm", tokio::test(flavor = "current_thread"))]
    async fn a_shutdown_wakes_a_caller_waiting_on_the_rekey() {
        citadel_logging::setup_log();

        // Only Alice gets a manager. The peer end of her sink is held here and
        // never read: her AliceToBob is delivered and simply never answered.
        //
        // Two cheaper setups were tried first and both produced a test that
        // passed with the fix removed -- i.e. measured nothing. Shutting a real
        // Bob down and triggering immediately let Bob answer normally, because
        // shutdown() only signals and his task keeps serving rekeys until it has
        // seen ~2s of quiet. Waiting that quiet out instead killed Bob's
        // receiver, so Alice's *send* failed and she returned an error without
        // ever reaching the wait loop. Parking her needs a send that succeeds
        // into silence.
        let (alice_container, _bob_container) = setup_endpoint_containers::<StackedRatchet>(
            SecurityLevel::Standard,
            EncryptionAlgorithm::AES_GCM_256,
            KemAlgorithm::MlKem768Fips203,
        );
        let (tx_alice, peer_inbox) = futures::channel::mpsc::unbounded();
        let (peer_sink, rx_alice) = futures::channel::mpsc::unbounded();
        let alice_manager: TestRatchetManager<StackedRatchet, ()> = RatchetManager::new(
            Box::new(tx_alice)
                as Box<dyn RatchetManagerSink<(), Error = futures::channel::mpsc::SendError>>,
            Box::new(rx_alice) as Box<dyn RatchetManagerStream<()>>,
            alice_container,
            TEST_PSKS,
        );

        let alice = alice_manager.clone();
        let waiting = citadel_io::tokio::spawn(async move { alice.trigger_rekey(true).await });

        // Let Alice reach the wait loop before the process under test goes away.
        citadel_io::time::sleep(Duration::from_secs(1)).await;
        let _ = alice_manager.shutdown();

        // shutdown_rx_task deliberately lingers for packets still in transit, so
        // allow well past that -- but far below the point where this would be
        // indistinguishable from the hang it is testing for.
        let outcome = citadel_io::time::timeout(Duration::from_secs(30), waiting).await;

        // Held until after the wait: dropping either would break Alice's send or
        // end her inbound stream, and she would leave the wait loop for a reason
        // that has nothing to do with what this test is about.
        drop((peer_inbox, peer_sink));

        assert!(
            outcome.is_ok(),
            "trigger_rekey never returned after the rekey process shut down: the \
             caller is parked on a notification that can no longer be sent"
        );
    }

    #[rstest]
    #[timeout(std::time::Duration::from_secs(60))]
    #[cfg_attr(not(target_family = "wasm"), tokio::test(flavor = "multi_thread"))]
    #[cfg_attr(target_family = "wasm", tokio::test(flavor = "current_thread"))]
    async fn test_ratchet_manager_one_at_a_time() {
        citadel_logging::setup_log();
        let (alice_manager, bob_manager) = create_ratchet_managers::<StackedRatchet, ()>();
        // Reduce rounds in coverage mode due to 2-5x instrumentation overhead
        #[cfg(coverage)]
        const ROUNDS: usize = 20;
        #[cfg(not(coverage))]
        const ROUNDS: usize = 100;
        for _ in 0..ROUNDS {
            run_round_one_node_only(alice_manager.clone(), bob_manager.clone()).await;
        }

        assert_eq!(
            alice_manager.session_crypto_state.latest_usable_version(),
            ROUNDS as u32
        );
        assert_eq!(
            bob_manager.session_crypto_state.latest_usable_version(),
            ROUNDS as u32
        );
    }

    /// Alice with a peer that receives her AliceToBob and never answers: her
    /// rekey stays pending (declared = current + 1) for as long as the test
    /// holds the returned channel ends.
    fn manager_with_a_silent_peer() -> (
        TestRatchetManager<StackedRatchet, u64>,
        impl Sized, // peer ends; dropping them ends Alice's stream or send
    ) {
        let (alice_container, _bob_container) = setup_endpoint_containers::<StackedRatchet>(
            SecurityLevel::Standard,
            EncryptionAlgorithm::AES_GCM_256,
            KemAlgorithm::MlKem768Fips203,
        );
        let (tx_alice, peer_inbox) = futures::channel::mpsc::unbounded();
        let (peer_sink, rx_alice) = futures::channel::mpsc::unbounded();
        let alice = RatchetManager::new(
            Box::new(tx_alice)
                as Box<dyn RatchetManagerSink<u64, Error = futures::channel::mpsc::SendError>>,
            Box::new(rx_alice) as Box<dyn RatchetManagerStream<u64>>,
            alice_container,
            TEST_PSKS,
        );
        (alice, (peer_inbox, peer_sink))
    }

    /// "Not ready" must not wake the queue drainer.
    ///
    /// The messenger's drainer (messaging.rs) waits on the rekey-finished
    /// channel, calls trigger_rekey_with_payload(.., false) on every
    /// notification, and waits again when the payload comes back unsent. If
    /// the not-ready return itself sends a notification, the drainer's next
    /// wait is already satisfied and it re-enters at once: a busy loop for as
    /// long as the rekey is pending. That loop is what filled the Windows CI
    /// log (~870k re-entries in one 34s run of the kyber stress test).
    #[rstest]
    #[timeout(std::time::Duration::from_secs(60))]
    #[cfg_attr(not(target_family = "wasm"), tokio::test(flavor = "multi_thread"))]
    #[cfg_attr(target_family = "wasm", tokio::test(flavor = "current_thread"))]
    async fn a_rekey_that_is_not_ready_does_not_wake_the_queue_drainer() {
        citadel_logging::setup_log();
        let (alice, peer) = manager_with_a_silent_peer();
        let mut drainer_wakeups = alice.take_on_rekey_finished_event_listener().unwrap();

        let first = alice.trigger_rekey_with_payload(Some(1), false).await;
        assert!(
            matches!(first, Ok(None)),
            "the first payload should ride the rekey's AliceToBob"
        );
        let second = alice.trigger_rekey_with_payload(Some(2), false).await;
        assert!(
            matches!(second, Ok(Some(2))),
            "with a rekey pending, the second payload must come back unsent"
        );

        let woken = drainer_wakeups.try_recv();
        drop(peer);
        assert!(
            woken.is_err(),
            "the not-ready return notified the drainer, which would call straight \
             back in and get the same answer: {woken:?}"
        );
    }

    /// A rekey the peer never answers must still end, and say so.
    ///
    /// trigger_rekey sends AliceToBob without leaving the Idle role; the role
    /// changes only when the peer answers. The rekey loop's Idle wait had no
    /// deadline (it `continue`d every 300s), so an unanswered declaration was
    /// only ever cleared by the 60s staleness check at trigger_rekey's entry --
    /// reachable only by a caller that keeps calling. The messenger's busy loop
    /// was, in effect, that caller. Without it, the loop itself has to
    /// abandon the round: reset the declaration and notify the drainer.
    #[cfg(not(target_family = "wasm"))]
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_rekey_the_peer_never_answers_is_abandoned_and_reported() {
        citadel_logging::setup_log();
        let (alice, peer) = manager_with_a_silent_peer();
        let mut drainer_wakeups = alice.take_on_rekey_finished_event_listener().unwrap();

        assert!(matches!(
            alice.trigger_rekey_with_payload(Some(1), false).await,
            Ok(None)
        ));
        let state = alice.session_crypto_state();
        assert_eq!(
            state.declared_next_version(),
            state.latest_usable_version() + 1
        );

        // Paused clock: this wait costs virtual time only. Ten minutes is well
        // past any deadline the loop should apply, and far short of forever.
        let woken =
            citadel_io::time::timeout(Duration::from_secs(600), drainer_wakeups.recv()).await;
        let declared_after = state.declared_next_version();
        let latest_after = state.latest_usable_version();
        drop(peer);

        assert!(
            woken.is_ok(),
            "an unanswered rekey never concluded: the drainer was never woken, so \
             every queued Perfect-mode message would wait forever"
        );
        assert_eq!(
            declared_after, latest_after,
            "the abandoned declaration must be reset so the next rekey can start"
        );
    }
}

#[path = "ratchet_manager_epochs.rs"]
mod epochs;

#[cfg(all(test, not(target_family = "wasm")))]
#[path = "ratchet_manager_offload_tests.rs"]
mod offload_tests;

#[cfg(all(test, not(target_family = "wasm")))]
#[path = "ratchet_manager_cancel_tests.rs"]
mod cancel_tests;

#[cfg(all(test, not(target_family = "wasm")))]
#[path = "ratchet_manager_epoch_tests.rs"]
mod epoch_tests;

#[cfg(all(test, not(target_family = "wasm")))]
#[path = "ratchet_manager_retain_tests.rs"]
mod retain_tests;

#[cfg(all(test, not(target_family = "wasm")))]
#[path = "ratchet_manager_round_deadline_tests.rs"]
mod round_deadline_tests;
