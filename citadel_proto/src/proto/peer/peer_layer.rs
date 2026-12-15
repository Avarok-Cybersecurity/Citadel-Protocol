/*!
# Peer Layer Module

This module implements the core peer-to-peer networking layer for the Citadel Protocol, providing high-level abstractions for managing peer connections, message groups, and peer signal routing.

## Features
- **Peer Signal Management**: Handles routing and tracking of peer signals between nodes
- **Message Group Support**: Implements group messaging functionality with support for concurrent and pending peers
- **Ticket-based Connection Handling**: Uses unique tickets for tracking connection attempts and simultaneous connections
- **Timeout Management**: Provides configurable timeouts for peer operations with callback support
- **HyperLAN Integration**: Specialized support for HyperLAN client communication and state management

## Core Components
- `HyperNodePeerLayer`: Main interface for peer operations and message group management
- `PeerSignal`: Enum representing different types of peer-to-peer communication signals
- `MessageGroup`: Handles group messaging with support for concurrent and pending peers
- `TrackedPosting`: Tracks peer signal states with timeout support

## Important Notes
1. Peer signals are tracked using unique tickets per session to prevent unintended expiration
2. Message groups support both concurrent (active) and pending (invited) peers
3. The module integrates with HyperLAN for advanced networking capabilities
4. Proper cleanup is handled through the `on_session_shutdown` method

## Related Components
- `session`: Manages the overall session state
- `packet_processor`: Handles packet processing and routing
- `state_container`: Manages connection state
- `message_group`: Implements group messaging functionality

*/

use crate::error::NetworkError;
use crate::macros::SyncContextRequirements;
use crate::proto::disconnect_tracker::DisconnectToken;
use crate::proto::packet_processor::includes::Instant;
use crate::proto::packet_processor::peer::group_broadcast::GroupBroadcast;
use crate::proto::peer::message_group::{MessageGroup, MessageGroupPeer};
use crate::proto::peer::peer_crypt::KeyExchangeProcess;
use crate::proto::remote::Ticket;
use crate::proto::session_map::SessionKey;
use citadel_crypt::ratchets::Ratchet;
use citadel_io::time::Duration;
use citadel_io::time::{delay_queue, DelayQueue};
use citadel_io::{error, ErrorCode};
use citadel_types::crypto::PreSharedKey;
use citadel_types::prelude::PeerInfo;
pub use citadel_types::proto::{ClientConnectionType, PeerConnectionType};
use citadel_types::proto::{
    GroupType, MessageGroupKey, MessageGroupOptions, SessionSecuritySettings, UdpMode,
    VirtualObjectMetadata,
};
use citadel_user::backend::PersistenceHandler;
use citadel_user::device_cert::DeviceId;
use citadel_user::serialization::SyncIO;
use futures::task::AtomicWaker;
use futures::task::{Context, Poll};
use futures::Stream;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;
use uuid::Uuid;

pub trait PeerLayerTimeoutFunction: FnOnce(PeerSignal) + SyncContextRequirements {}
impl<T: FnOnce(PeerSignal) + SyncContextRequirements> PeerLayerTimeoutFunction for T {}

/// When HyperLAN client A needs to send a POST_REGISTER signal to HyperLAN client B (who is disconnected),
/// the request needs to stay in memory until either the peer joins OR HyperLAN client A disconnects. Hence the need for this layer
pub struct CitadelNodePeerLayerInner<R: Ratchet> {
    // When a signal is routed to the target destination, the server needs to keep track of the state while awaiting
    pub(crate) persistence_handler: PersistenceHandler<R, R>,
    /// Groups by their creator's cid (`MessageGroupKey::cid`), which is the group's id and stays
    /// so after ownership passes; the current owner is `MessageGroup::owner`.
    pub(crate) message_groups: HashMap<u64, HashMap<u128, MessageGroup>>,
    /// Where each group's durable row is (see `group_persistence`).
    pub(crate) group_rows: HashMap<MessageGroupKey, crate::proto::peer::group_persistence::Row>,
    /// Sessions waiting for a group that does not exist yet (see `group_watch`).
    pub(crate) group_watches: HashMap<u64, HashMap<MessageGroupKey, Vec<Ticket>>>,
    /// Waits for members to apply each group's latest Commit (see `group_commit_gate`).
    pub(crate) commit_gates: crate::proto::peer::group_commit_gate::CommitGates,
    /// For each session, the tickets of its crossed dials that were merged into the other side's,
    /// oldest first, at most [`MAX_CROSSED_TICKET_MAPPINGS_PER_SESSION`]; dropped with the session.
    pub(crate) simultaneous_ticket_mappings:
        HashMap<u64, std::collections::VecDeque<(Ticket, Ticket)>>,
    waker: Arc<AtomicWaker>,
    inner: Arc<citadel_io::RwLock<SharedInner>>,
}

#[derive(Default)]
struct SharedInner {
    observed_postings: HashMap<u64, HashMap<Ticket, TrackedPosting>>,
    /// Each cid's live sessions, one per device, by `init_time`, recorded as they are admitted
    /// (see `incarnations`).
    admitted: crate::proto::peer::incarnations::Incarnations,
    delay_queue: DelayQueue<(u64, Ticket)>,
}

// message group byte map key layout:
// implicated cid = implicated cid -> key = (u128."concurrent" OR u128."pending") -> u64 (peer cid)

/// The byte map (`(cid, 0, PEER_MAILBOX_MAP, <key>)`) where a server holds the signals it mails to
/// an offline `cid`, each a serialized [`PeerSignal`], until `cid` next connects. A peer-routed
/// signal's key names its sender and is bounded per sender (see `mailbox`); a group broadcast's
/// key is a bare uuid.
pub const PEER_MAILBOX_MAP: &str = "mailbox";

/// How long a deregistration's posting waits for the other side's crossing one. Two
/// deregistrations cross only while both are in flight to the server; one arriving later finds
/// the pair already gone and is answered as such.
pub const SIMULTANEOUS_DEREGISTER_WINDOW: Duration = Duration::from_secs(30);

/// The most crossed-dial ticket mappings one session holds. A mapping only re-addresses a late
/// error for a dial merged into the other side's; a session has a few dials crossing at once at
/// most, so the oldest beyond this has long since settled.
pub const MAX_CROSSED_TICKET_MAPPINGS_PER_SESSION: usize = 64;

/// The most routed requests one session may have awaiting an answer at once. An invitation
/// waits up to an hour; an application inviting or dialling more peers than this at once is
/// asking the server to hold its requests faster than peers answer them.
pub const MAX_PENDING_POSTINGS_PER_SESSION: usize = 256;

#[derive(Clone)]
pub struct CitadelNodePeerLayer<R: Ratchet> {
    pub(crate) inner: std::sync::Arc<citadel_io::tokio::sync::RwLock<CitadelNodePeerLayerInner<R>>>,
    waker: std::sync::Arc<AtomicWaker>,
    /// The same state as `inner.inner`, reachable without the async lock, so a session is
    /// admitted here synchronously with the session manager's map.
    shared: Arc<citadel_io::RwLock<SharedInner>>,
    /// A group's lock is held while a broadcast of it is positioned, mailed or sent, and while a
    /// member's backlog of it is replayed (see `group_resume`), so nothing is held after a replay
    /// and nothing overtakes one. What it guards is that group's order (`group_sequencer`): one
    /// broadcast of a group is positioned at a time, in the order members' streams are written.
    /// Taken before the registry lock (`inner`), never while holding it; one group's at a time.
    pub(crate) group_order: Arc<crate::proto::peer::group_order_locks::GroupOrderLocks>,
    /// On a member's node: the positions of each group already handed to the application.
    pub(crate) group_delivered:
        Arc<citadel_io::Mutex<crate::proto::peer::group_delivered::GroupDelivered>>,
    /// On a client's node: the mail last handed to the application, per account.
    pub(crate) mail_delivered:
        Arc<citadel_io::Mutex<crate::proto::peer::mail_delivered::MailDelivered>>,
}

pub struct CitadelNodePeerLayerExecutor {
    inner: Arc<citadel_io::RwLock<SharedInner>>,
    waker: Arc<AtomicWaker>,
}

/// We don't use an "on_success" here because it would be structurally redundant. On success, the target node should
/// provide the packet. In that case, upon reception, the correlated [`TrackedPosting`] should be cleared
pub struct TrackedPosting {
    pub(crate) signal: PeerSignal,
    pub(crate) key: delay_queue::Key,
    pub(crate) crossing: Crossing,
    /// The device whose session posted it: the answer goes back to that session, not to
    /// whichever device of the account is signed in.
    pub(crate) origin: DeviceId,
    pub(crate) on_timeout: Box<dyn PeerLayerTimeoutFunction>,
}

/// Whether a posted dial may be merged with the other side's crossing dial
/// ([`CitadelNodePeerLayerInner::check_simultaneous_connect`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Crossing {
    /// Made while the pair had no live link: a dial from the other side crosses it.
    Open,
    /// Made while the pair's link was live, so the receiver answers it from that link (it folds
    /// it into the link, or refuses it). It is never merged: by the time the other side dials
    /// again the link has ended, and the dialler of this one has moved on with it -- merging
    /// would answer the new dial with an accept on behalf of a peer no longer dialling.
    OverLiveLink,
}

/// How the receiver answered a posted request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// It accepted: for a dial, the pair's link is established now.
    Accepts,
    /// It declined, or the protocol refused for it.
    Refuses,
}

impl<R: Ratchet> CitadelNodePeerLayerInner<R> {
    /// Whether `incarnation` is current and no other device's session of `cid` is live: the
    /// session whose end ends the account's presence here.
    pub(crate) fn is_last_live_session(&self, cid: u64, incarnation: Instant) -> bool {
        let shared = self.inner.read();
        shared.admitted.is_current(cid, incarnation)
            && !shared.admitted.others_live(cid, incarnation)
    }

    /// `cid`'s most recently admitted live session, if one is admitted.
    pub(crate) fn current_session(&self, cid: u64) -> Option<Instant> {
        self.inner.read().admitted.newest(cid)
    }
}

impl TrackedPosting {
    pub fn new(
        signal: PeerSignal,
        key: delay_queue::Key,
        crossing: Crossing,
        origin: DeviceId,
        on_timeout: impl FnOnce(PeerSignal) + SyncContextRequirements,
    ) -> Self {
        Self {
            signal,
            key,
            crossing,
            origin,
            on_timeout: Box::new(on_timeout),
        }
    }
}

impl<R: Ratchet> CitadelNodePeerLayer<R> {
    #[allow(clippy::arc_with_non_send_sync)]
    pub fn new(persistence_handler: PersistenceHandler<R, R>) -> CitadelNodePeerLayer<R> {
        let waker = Arc::new(AtomicWaker::new());
        let shared = Arc::new(citadel_io::RwLock::new(SharedInner::default()));
        let inner = CitadelNodePeerLayerInner {
            waker: waker.clone(),
            inner: shared.clone(),
            simultaneous_ticket_mappings: Default::default(),
            persistence_handler,
            message_groups: HashMap::new(),
            group_rows: HashMap::new(),
            group_watches: HashMap::new(),
            commit_gates: Default::default(),
        };
        let inner = Arc::new(citadel_io::tokio::sync::RwLock::new(inner));

        Self {
            inner,
            waker,
            shared,
            group_order: Default::default(),
            group_delivered: Default::default(),
            mail_delivered: Default::default(),
        }
    }

    /// `incarnation` (a session's `init_time`) is now `device`'s session of `cid`. Called as the
    /// session is admitted, under the session manager's lock, with its insert into the session
    /// map.
    pub fn admit(&self, cid: u64, device: DeviceId, incarnation: Instant) {
        self.shared.write().admitted.admit(cid, device, incarnation);
    }

    /// The end of `incarnation`'s shutdown: it is no longer one of `cid`'s live sessions.
    pub fn retire(&self, cid: u64, incarnation: Instant) {
        self.shared.write().admitted.retire(cid, incarnation);
    }

    pub async fn create_executor(&self) -> CitadelNodePeerLayerExecutor {
        CitadelNodePeerLayerExecutor {
            waker: self.waker.clone(),
            inner: self.inner.read().await.inner.clone(),
        }
    }

    #[allow(unused_results)]
    /// This should be called during the DO_CONNECT phase
    pub async fn register_peer(
        &self,
        cid: u64,
    ) -> Result<Option<crate::proto::peer::mailbox::TakenMail>, NetworkError> {
        let pers = {
            let mut this_orig = self.inner.write().await;

            this_orig.message_groups.entry(cid).or_insert_with(|| {
                log::trace!(target: "citadel", "Adding message group hashmap for {cid}");
                HashMap::new()
            });
            let mut this = this_orig.inner.write();

            // Otherwise, add only if it doesn't already exist
            this.observed_postings.entry(cid).or_insert_with(|| {
                log::trace!(target: "citadel", "Adding observed postings handler for {cid}");
                HashMap::new()
            });

            this_orig.persistence_handler.clone()
        };

        // The mail stays held until the login carrying it is confirmed (`acknowledge_mail`).
        crate::proto::peer::mailbox::take(&pers, cid).await
    }

    /// `cid` confirmed the login that carried `keys` of its mail: they are no longer held.
    pub async fn acknowledge_mail(&self, cid: u64, keys: &[String]) -> Result<(), NetworkError> {
        let pers = self.inner.read().await.persistence_handler.clone();
        crate::proto::peer::mailbox::acknowledge(&pers, cid, keys).await
    }

    /// Cleans up the internal entries. The cid's owned message groups are NOT removed here: a
    /// session ending is not leaving (see `group_retention::on_owner_departure`).
    #[allow(unused_results)]
    ///
    /// Only the cid's last live session releases them, and only while it is current: one that a newer session replaced would
    /// otherwise take that session's postings with it, and every PostConnect it then made failed
    /// ("Unable to find session_cid in observed_posting", and the peer's accept: "Tracked posting
    /// ... does not exist").
    pub async fn on_session_shutdown(
        &self,
        session_cid: u64,
        incarnation: Instant,
    ) -> Result<(), NetworkError> {
        {
            let mut this = self.inner.write().await;
            {
                let mut shared = this.inner.write();
                if !shared.admitted.is_current(session_cid, incarnation) {
                    log::trace!(target: "citadel", "Session {session_cid} ended after a newer one was admitted; its peer-layer state stays");
                    return Ok(());
                }
                if shared.admitted.others_live(session_cid, incarnation) {
                    log::trace!(target: "citadel", "A session of {session_cid} ended while another device's is live; the account's peer-layer state stays");
                    return Ok(());
                }
                shared.observed_postings.remove(&session_cid);
            }
            this.simultaneous_ticket_mappings.remove(&session_cid);
            // A member is back in its groups only once its next session resumes them.
            for group in this
                .message_groups
                .values_mut()
                .flat_map(|g| g.values_mut())
            {
                group.resumed.remove(&session_cid);
            }
        }
        // Unconfirmed mail stays held for the next login (see `mailbox`).
        Ok(())
    }

    /// Creates a new [MessageGroup]. Returns the key upon completion
    #[allow(unused_results)]
    pub async fn create_new_message_group(
        &self,
        session_cid: u64,
        initial_peers: &Vec<u64>,
        options: MessageGroupOptions,
    ) -> Option<MessageGroupKey> {
        let mut this = self.inner.write().await;
        let map = this.message_groups.get_mut(&session_cid)?;
        let mgid = options.id;
        if map.len() <= u8::MAX as usize {
            if let std::collections::hash_map::Entry::Vacant(e) = map.entry(mgid) {
                let mut message_group = MessageGroup {
                    owner: session_cid,
                    concurrent_peers: HashMap::new(),
                    pending_peers: HashMap::with_capacity(initial_peers.len()),
                    options,
                    rates: Default::default(),
                    tree: 0,
                    // The owner founds the group from its live session.
                    resumed: std::iter::once(session_cid).collect(),
                };
                // insert peers into the pending_peers map to allow/process AcceptMembership signals
                for peer_cid in initial_peers {
                    let peer_cid = *peer_cid;
                    message_group
                        .pending_peers
                        .insert(peer_cid, MessageGroupPeer { peer_cid });
                }

                // add the session_cid to the concurrent peers
                message_group.concurrent_peers.insert(
                    session_cid,
                    MessageGroupPeer {
                        peer_cid: session_cid,
                    },
                );

                e.insert(message_group);
                let key = MessageGroupKey {
                    cid: session_cid,
                    mgid,
                };
                // A group the server cannot keep would vanish at its next restart with nobody
                // told, so refuse it now, where the creator is told (`CreateResponse { key: None }`).
                if let Err(err) = this.persist_group(key).await {
                    log::error!(target: "citadel", "Refusing to create {key:?}: {err}");
                    let _ = this.message_groups.get_mut(&session_cid)?.remove(&mgid);
                    return None;
                }
                Some(key)
            } else {
                None
            }
        } else {
            log::warn!(target: "citadel", "The maximum number of groups per session has been reached for {session_cid}");
            None
        }
    }

    /// removes a [MessageGroup]
    pub async fn remove_message_group(&self, key: MessageGroupKey) -> Option<MessageGroup> {
        let mut this = self.inner.write().await;
        let map = this.message_groups.get_mut(&key.cid)?;
        let removed = map.remove(&key.mgid);
        if removed.is_some() {
            this.commit_gates.close(key);
            this.persist_group_or_log(key).await;
            // Never waits on a group's lock (it only tries one nobody references), so taking it
            // under the registry lock keeps the order above.
            let groups = &this.message_groups;
            self.group_order.prune(|k| {
                groups
                    .get(&k.cid)
                    .is_none_or(|map| !map.contains_key(&k.mgid))
            });
        }
        removed
    }

    #[allow(unused_results)]
    pub async fn add_pending_peers_to_group(&self, key: MessageGroupKey, peers: Vec<u64>) {
        let mut this = self.inner.write().await;
        if let Some(map) = this.message_groups.get_mut(&key.cid) {
            if let Some(entry) = map.get_mut(&key.mgid) {
                for peer_cid in peers {
                    let insert = MessageGroupPeer { peer_cid };
                    entry.pending_peers.insert(peer_cid, insert);
                }
                this.persist_group_or_log(key).await;
            } else {
                log::warn!(target: "citadel", "Unable to locate MGID. Peers will not be able to accept");
            }
        }
    }

    #[allow(unused_results)]
    // Upgrades a peer from pending to concurrent (enabled reception of broadcasts)
    pub async fn upgrade_peer_in_group(&self, key: MessageGroupKey, peer_cid: u64) -> bool {
        let mut this = self.inner.write().await;
        if let Some(map) = this.message_groups.get_mut(&key.cid) {
            if let Some(entry) = map.get_mut(&key.mgid) {
                if let Some(peer) = entry.pending_peers.remove(&peer_cid) {
                    entry.concurrent_peers.insert(peer_cid, peer);
                    this.persist_group_or_log(key).await;
                    return true;
                }
            }
        }

        false
    }

    #[allow(unused_results)]
    // Removes a peer from pending
    pub async fn remove_pending_peer_from_group(
        &self,
        key: MessageGroupKey,
        peer_cid: u64,
    ) -> bool {
        let mut this = self.inner.write().await;
        if let Some(map) = this.message_groups.get_mut(&key.cid) {
            if let Some(entry) = map.get_mut(&key.mgid) {
                if entry.pending_peers.remove(&peer_cid).is_some() {
                    this.persist_group_or_log(key).await;
                    return true;
                }
            }
        }

        false
    }

    /// Determines if the [MessageGroupKey] maps to a [MessageGroup]
    pub async fn message_group_exists(&self, key: MessageGroupKey) -> bool {
        let this = self.inner.read().await;
        if let Some(map) = this.message_groups.get(&key.cid) {
            map.contains_key(&key.mgid)
        } else {
            false
        }
    }

    /// Returns the set of peers in a [MessageGroup]
    pub async fn get_peers_in_message_group(&self, key: MessageGroupKey) -> Option<Vec<u64>> {
        let this = self.inner.read().await;
        let map = this.message_groups.get(&key.cid)?;
        let message_group = map.get(&key.mgid)?;
        let peers = message_group
            .concurrent_peers
            .keys()
            .cloned()
            .collect::<Vec<u64>>();
        if peers.is_empty() {
            None
        } else {
            Some(peers)
        }
    }

    /// Removes the provided peers from the group. Returns a set of peers that were removed successfully, as well as the remaining peers
    pub async fn remove_peers_from_message_group(
        &self,
        key: MessageGroupKey,
        mut peers: Vec<u64>,
    ) -> Result<(Vec<u64>, Vec<u64>), ()> {
        let mut this = self.inner.write().await;
        let map = this.message_groups.get_mut(&key.cid).ok_or(())?;
        let message_group = map.get_mut(&key.mgid).ok_or(())?;
        //let mut peers_removed = Vec::new();
        // Keep all the peers that were not removed. I.e., if the remove operation returns None
        // then that peer wasn't removed and hence should stay in the vec
        peers.retain(|peer| message_group.concurrent_peers.remove(peer).is_some());

        let peers_remaining = message_group
            .concurrent_peers
            .keys()
            .cloned()
            .collect::<Vec<u64>>();
        let peers_successfully_removed = peers;
        if !peers_successfully_removed.is_empty() {
            this.persist_group_or_log(key).await;
        }

        Ok((peers_successfully_removed, peers_remaining))
    }

    /// The groups `cid` owns now: those it created and still owns, and those it succeeded to.
    pub async fn list_message_groups_for(&self, cid: u64) -> Vec<MessageGroupKey> {
        self.inner
            .read()
            .await
            .message_groups
            .iter()
            .flat_map(|(creator, groups)| {
                groups
                    .iter()
                    .filter(|(_, group)| group.owner == cid)
                    .map(|(mgid, _)| MessageGroupKey {
                        cid: *creator,
                        mgid: *mgid,
                    })
            })
            .collect()
    }

    /// The groups, owned now by someone else, that list `cid` as a member.
    ///
    /// Membership is recorded here (by owner) and outlives the member's session, but the member's
    /// group keys do not, so a re-established session uses this to find the groups it must rejoin.
    pub async fn list_message_groups_with_member(&self, cid: u64) -> Vec<MessageGroupKey> {
        self.inner
            .read()
            .await
            .message_groups
            .iter()
            .flat_map(|(creator, groups)| {
                groups
                    .iter()
                    .filter(|(_, group)| {
                        group.owner != cid && group.concurrent_peers.contains_key(&cid)
                    })
                    .map(|(mgid, _)| MessageGroupKey {
                        cid: *creator,
                        mgid: *mgid,
                    })
            })
            .collect()
    }

    /// returns true if auto-accepted, false if requires the owner to accept
    /// returns None if the key does not match an active group
    pub async fn request_join(&self, peer_cid: u64, key: MessageGroupKey) -> Option<bool> {
        let mut write = self.inner.write().await;
        let group = write.message_groups.get_mut(&key.cid)?.get_mut(&key.mgid)?;
        if group.options.group_type == GroupType::Public {
            let _ = group
                .concurrent_peers
                .insert(peer_cid, MessageGroupPeer { peer_cid });
            write.persist_group_or_log(key).await;
            Some(true)
        } else {
            Some(false)
        }
    }

    /// returns true if added successfully, or false if not (mailbox may be overloaded)
    /// `add_queue_if_non_existing`: Creates an event queue if non-existing (useful if target not connected yet)
    /// `target_cid`: Should be the destination
    #[allow(unused_results)]
    pub async fn try_add_mailbox(
        pers: &PersistenceHandler<R, R>,
        target_cid: u64,
        signal: PeerSignal,
    ) -> Result<(), NetworkError> {
        let serialized = signal
            .serialize_to_vector()
            .map_err(|err| NetworkError::generic(err.into_string()))?;
        let sub_key = Uuid::new_v4().to_string();

        let _ = pers
            .store_byte_map_value(target_cid, 0, PEER_MAILBOX_MAP, &sub_key, serialized)
            .await?;
        Ok(())
    }
}

impl CitadelNodePeerLayerExecutor {
    pub(self) fn poll_purge(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::convert::Infallible>> {
        self.waker.register(cx.waker());

        let mut this = self.inner.write();

        while let Some(res) = futures::ready!(this.delay_queue.poll_expired(cx)) {
            let (session_cid, ticket) = res.into_inner();
            if let Some(active_postings) = this.observed_postings.get_mut(&session_cid) {
                if let Some(posting) = active_postings.remove(&ticket) {
                    log::warn!(target: "citadel", "Running on_timeout for active posting {ticket} for CID {session_cid}");
                    (posting.on_timeout)(posting.signal)
                } else {
                    log::warn!(target: "citadel", "Attempted to remove active posting {session_cid} for CID {ticket}, but failed");
                }
            }
        }

        Poll::Ready(Ok(()))
    }
}

impl<R: Ratchet> CitadelNodePeerLayerInner<R> {
    pub fn insert_mapped_ticket(&mut self, cid: u64, ticket: Ticket, mapped_ticket: Ticket) {
        let mappings = self.simultaneous_ticket_mappings.entry(cid).or_default();
        mappings.retain(|(held, _)| *held != ticket);
        if mappings.len() == MAX_CROSSED_TICKET_MAPPINGS_PER_SESSION {
            let _ = mappings.pop_front();
        }
        mappings.push_back((ticket, mapped_ticket));
    }

    pub fn take_mapped_ticket(&mut self, cid: u64, ticket: Ticket) -> Option<Ticket> {
        let mappings = self.simultaneous_ticket_mappings.get_mut(&cid)?;
        let index = mappings.iter().position(|(held, _)| *held == ticket)?;
        mappings.remove(index).map(|(_, mapped)| mapped)
    }
    /// Determines if `peer_cid` is already attempting to register to `session_cid`
    /// Returns the target's ticket for their corresponding request
    pub fn check_simultaneous_register(
        &mut self,
        session_cid: u64,
        peer_cid: u64,
    ) -> Option<Ticket> {
        log::trace!(target: "citadel", "Checking simultaneous register between {session_cid} and {peer_cid}");

        self.check_simultaneous_event(peer_cid, |posting| if let PeerSignal::PostRegister { peer_conn_type: conn, inviter_username: _, invitee_username: _, ticket_opt: _, invitee_response: None, .. } = &posting.signal {
            log::trace!(target: "citadel", "Checking if posting from conn={conn:?} ~ {session_cid:?}");
            if let PeerConnectionType::LocalGroupPeer { session_cid: _, peer_cid: b } = conn {
                *b == session_cid
            } else {
                false
            }
        } else {
            false
        })
    }

    /// Determines if `peer_cid` is already attempting to connect to `session_cid`
    /// Returns the target's ticket and signal for their corresponding request
    pub fn check_simultaneous_connect(
        &mut self,
        session_cid: u64,
        peer_cid: u64,
    ) -> Option<Ticket> {
        log::trace!(target: "citadel", "Checking simultaneous register between {session_cid} and {peer_cid}");

        self.check_simultaneous_event(peer_cid, |posting| if let PeerSignal::PostConnect { peer_conn_type: conn, .. } = &posting.signal {
            log::trace!(target: "citadel", "Checking if posting from conn={conn:?} ~ {session_cid:?}");
            if posting.crossing != Crossing::Open {
                return false;
            }
            if let PeerConnectionType::LocalGroupPeer { session_cid: _, peer_cid: b } = conn {
                *b == session_cid
            } else {
                false
            }
        } else {
            false
        })
    }

    /// The security settings `peer_cid` offered in its pending `PostConnect` posting `ticket`,
    /// the one [`Self::check_simultaneous_connect`] matched.
    pub fn pending_connect_offer(
        &self,
        peer_cid: u64,
        ticket: Ticket,
    ) -> Option<SessionSecuritySettings> {
        let this = self.inner.read();
        match &this.observed_postings.get(&peer_cid)?.get(&ticket)?.signal {
            PeerSignal::PostConnect {
                session_security_settings,
                ..
            } => Some(*session_security_settings),
            _ => None,
        }
    }

    /// Whether `session_cid` may route one more request that awaits an answer: it holds fewer
    /// than [`MAX_PENDING_POSTINGS_PER_SESSION`].
    pub fn admit_posting(&self, session_cid: u64) -> Result<(), NetworkError> {
        let held = self
            .inner
            .read()
            .observed_postings
            .get(&session_cid)
            .map_or(0, HashMap::len);
        if held >= MAX_PENDING_POSTINGS_PER_SESSION {
            return Err(error!(
                ErrorCode::PendingRequestsAtCap,
                session_cid, MAX_PENDING_POSTINGS_PER_SESSION
            ));
        }
        Ok(())
    }

    /// Posts `session_cid`'s deregistration (`peer_conn_type`), done, for the other side's
    /// crossing one to find within [`SIMULTANEOUS_DEREGISTER_WINDOW`].
    pub async fn post_deregistration(
        &self,
        session: SessionKey,
        ticket: Ticket,
        peer_conn_type: PeerConnectionType,
    ) {
        self.insert_tracked_posting(
            session,
            SIMULTANEOUS_DEREGISTER_WINDOW,
            ticket,
            PeerSignal::DeregistrationSuccess { peer_conn_type },
            Crossing::Open,
            |_| {},
        )
        .await
    }

    /// Takes `peer_cid`'s pending deregistration of `session_cid`, if one is posted: the two
    /// requests crossed, and the first already removed the pair. A posting matches once, and
    /// only for [`SIMULTANEOUS_DEREGISTER_WINDOW`] after it was made, so a later registration
    /// of the same pair is never mistaken for one already removed.
    pub fn take_simultaneous_deregister(
        &mut self,
        session_cid: u64,
        peer_cid: u64,
    ) -> Option<Ticket> {
        log::trace!(target: "citadel", "Checking simultaneous deregister between {session_cid} and {peer_cid}");
        let ticket = self.check_simultaneous_event(peer_cid, |posting| {
            if let PeerSignal::DeregistrationSuccess {
                peer_conn_type: peer,
            } = &posting.signal
            {
                log::trace!(target: "citadel", "Checking if posting from {peer} == {session_cid}");
                peer.get_original_target_cid() == session_cid
            } else {
                false
            }
        })?;
        let _ = self.remove_tracked_posting_inner(peer_cid, ticket);
        Some(ticket)
    }

    fn check_simultaneous_event(
        &mut self,
        peer_cid: u64,
        fx: impl Fn(&TrackedPosting) -> bool,
    ) -> Option<Ticket> {
        let this = self.inner.read();
        let peer_map = this.observed_postings.get(&peer_cid)?;
        log::trace!(target: "citadel", "[simultaneous checking] peer_map len: {} | {:?}", peer_map.len(), peer_map.values().map(|r| &r.signal).collect::<Vec<_>>());
        peer_map
            .iter()
            .find(|(_, posting)| (fx)(posting))
            .map(|(ticket, _)| *ticket)
    }

    /// An observed posting is associated with the `session_cid`
    /// `on_timeout`: This function will be called if a timeout occurs. The provided session belongs to `session_cid`
    /// NOTE: the ticket MUST be unique per session, otherwise unexpired items may disappear unnecessarily! If the ticket ID's are provided
    /// by the HyperLAN client's side, this should work out
    #[allow(unused_results)]
    pub async fn insert_tracked_posting(
        &self,
        origin: SessionKey,
        timeout: Duration,
        ticket: Ticket,
        signal: PeerSignal,
        crossing: Crossing,
        on_timeout: impl FnOnce(PeerSignal) + SyncContextRequirements,
    ) {
        let session_cid = origin.cid;
        let mut this = self.inner.write();
        let delay_key = this.delay_queue.insert((session_cid, ticket), timeout);
        log::trace!(target: "citadel", "Creating TrackedPosting {session_cid} (Ticket: {ticket})");

        if let Some(map) = this.observed_postings.get_mut(&session_cid) {
            let tracked_posting =
                TrackedPosting::new(signal, delay_key, crossing, origin.device, on_timeout);
            map.insert(ticket, tracked_posting);

            std::mem::drop(this);
            self.waker.wake();
        } else {
            log::error!(target: "citadel", "Unable to find session_cid in observed_posting. Bad init state?");
        }
    }

    /// Consumes the tracked posting `answer` answers, like [`Self::remove_tracked_posting_inner`].
    /// When the answer accepts a `PostConnect`, it also atomically purges EVERY remaining pending
    /// `PostConnect` posting between the pair (both owners), in the same lock window. A refusal
    /// consumes only its own posting: the refuser's own dial to the dialler is still pending, and
    /// the dialler's answer to it must still find it (two dials crossed over a live link are each
    /// refused by the other side; purging on the first refusal left the second unanswerable).
    ///
    /// Rationale (CI reconnect-wedge root cause, part 2): consuming a `PostConnect` response IS
    /// the establishment commitment for the pair. Any other pending `PostConnect` between the
    /// two peers at that instant is the same logical attempt's companion (a double-forwarded
    /// simultaneous init, or a tiebreaker-voided request) and can never complete — but if left
    /// behind, a later `check_simultaneous_connect` will match it and simulate-accept against a
    /// ticket nobody awaits, wedging the NEXT reconnect. Purging here, synchronously with the
    /// forge, requires no assumptions about client signal ordering — unlike the removed
    /// Disconnect-arm purge, which raced late channel-drop cleanup signals against fresh
    /// reconnect postings (client request queues do not guarantee cross-request wire order).
    pub fn remove_answered_posting(
        &mut self,
        session_cid: u64,
        ticket: Ticket,
        peer_cid: u64,
        answer: Answer,
    ) -> Option<(PeerSignal, DeviceId)> {
        let consumed = self.remove_tracked_posting_inner(session_cid, ticket)?;
        if answer == Answer::Accepts && matches!(consumed.0, PeerSignal::PostConnect { .. }) {
            self.remove_pending_post_connect_owned_by(session_cid, peer_cid);
            self.remove_pending_post_connect_owned_by(peer_cid, session_cid);
        }
        Some(consumed)
    }

    /// The posting's signal and the device that posted it.
    pub fn remove_tracked_posting_inner(
        &mut self,
        session_cid: u64,
        ticket: Ticket,
    ) -> Option<(PeerSignal, DeviceId)> {
        log::trace!(target: "citadel", "Removing tracked posting for {session_cid} (ticket: {ticket})");
        let mut this = self.inner.write();
        if let Some(active_postings) = this.observed_postings.get_mut(&session_cid) {
            if let Some(active_posting) = active_postings.remove(&ticket) {
                log::trace!(target: "citadel", "Successfully removed tracked posting {session_cid} (ticket: {ticket})");
                let _ = this.delay_queue.remove(&active_posting.key);
                std::mem::drop(this);
                self.waker.wake();
                Some((active_posting.signal, active_posting.origin))
            } else {
                log::warn!(target: "citadel", "Tracked posting for {session_cid} (ticket: {ticket}) does not exist since key for ticket does not exist");
                None
            }
        } else {
            log::warn!(target: "citadel", "Tracked posting for {session_cid} (ticket: {ticket}) does not exist since key for cid does not exist");
            None
        }
    }

    /// Purges any pending `PostConnect` tracked-posting between `session_cid` and `peer_cid`
    /// (both directions). Called when a P2P virtual connection is torn down.
    ///
    /// A forwarded `PostConnect` that the receiving peer's client folds into a link without
    /// answering (the higher-CID tiebreak, or an exchange in progress) leaves its server-side
    /// posting un-consumed until its TTL; one made over the pair's live route is therefore
    /// [`Crossing::OverLiveLink`] and never merged. If such a stale
    /// posting survives into a subsequent *simultaneous* reconnect of the same pair,
    /// [`Self::check_simultaneous_connect`] matches it and fires the simulate-accept path with a
    /// dead ticket — the KEM never completes, `PeerChannelCreated` is never emitted, and the
    /// reconnect wedges until the SDK's 60s `RemoteP2pConnectTimeout`. Clearing the pair's
    /// postings on disconnect guarantees each reconnect starts from clean simultaneity state.
    /// Removes `owner`'s pending `PostConnect` postings for the (`owner`, `peer`) pair.
    ///
    /// OWNER-SCOPED ON PURPOSE (CI reconnect-wedge root cause): every client's signals ride one
    /// ordered primary stream, so by the time the server processes a signal from `owner`, any
    /// still-pending posting *owned by `owner`* for this pair is provably stale — `owner` cannot
    /// have a newer pending connect (it would still be behind this signal in the same stream).
    /// The same is NOT true for the peer's postings: the two clients' streams interleave
    /// arbitrarily, so a late Disconnect from `owner` (e.g. a queued channel-drop cleanup signal)
    /// can arrive AFTER the peer already posted its next reconnect attempt. Purging the peer's
    /// posting here deletes the routing anchor for that fresh handshake — the peer then never
    /// receives `PeerChannelCreated` and its `connect_to_peer` dies with
    /// `RemoteP2pConnectTimeout` after 60s (the release-mode flake on `stress_reconnect_p2p` /
    /// `reconnection_p2p_one_c2s`).
    pub fn remove_pending_post_connect_owned_by(&mut self, owner: u64, peer: u64) {
        let mut this = self.inner.write();
        let mut stale: Vec<(u64, Ticket)> = Vec::new();
        {
            let other = peer;
            if let Some(postings) = this.observed_postings.get(&owner) {
                for (ticket, posting) in postings.iter() {
                    if let PeerSignal::PostConnect {
                        peer_conn_type:
                            PeerConnectionType::LocalGroupPeer {
                                session_cid: a,
                                peer_cid: b,
                            },
                        ..
                    } = &posting.signal
                    {
                        if (*a == owner && *b == other) || (*a == other && *b == owner) {
                            stale.push((owner, *ticket));
                        }
                    }
                }
            }
        }

        if stale.is_empty() {
            return;
        }

        for (owner, ticket) in stale {
            // Remove the posting first (ends the &mut borrow of observed_postings), then evict
            // its delay-queue key so the timeout cannot fire for a now-dead posting.
            let key = this
                .observed_postings
                .get_mut(&owner)
                .and_then(|map| map.remove(&ticket))
                .map(|posting| posting.key);
            if let Some(key) = key {
                let _ = this.delay_queue.remove(&key);
                log::debug!(target: "citadel", "[peer-layer] purged stale PostConnect posting owned_by={owner} ticket={ticket}");
            }
        }

        std::mem::drop(this);
        self.waker.wake();
    }
}

impl Stream for CitadelNodePeerLayerExecutor {
    type Item = ();

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match futures::ready!(self.poll_purge(cx)) {
            Ok(_) => {
                // This will be awaken the next time an element is added or removed
                Poll::Pending
            }

            Err(_) => Poll::Ready(None),
        }
    }
}

impl futures::Future for CitadelNodePeerLayerExecutor {
    type Output = Result<(), NetworkError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match futures::ready!(self.poll_next(cx)) {
            Some(_) => Poll::Pending,
            None => Poll::Ready(Err(error!(ErrorCode::QueueHandlerShutdown))),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[allow(variant_size_differences)]
pub enum PeerSignal {
    PostRegister {
        peer_conn_type: PeerConnectionType,
        inviter_username: Username,
        invitee_username: Option<Username>,
        ticket_opt: Option<Ticket>,
        invitee_response: Option<PeerResponse>,
    },
    Deregister {
        peer_conn_type: PeerConnectionType,
    },
    PostConnect {
        peer_conn_type: PeerConnectionType,
        ticket_opt: Option<Ticket>,
        invitee_response: Option<PeerResponse>,
        session_security_settings: SessionSecuritySettings,
        udp_mode: UdpMode,
        // On the wire, this should be set to None. Should always be set to some value when submitting.
        #[serde(skip)]
        session_password: Option<PreSharedKey>,
    },
    Disconnect {
        peer_conn_type: PeerConnectionType,
        disconnect_response: Option<PeerResponse>,
        /// The connection that ended. Every connection that closes is reported with it (its
        /// channel's, its vConn's or its stream's end, and a disconnect the application asked
        /// for). `None` names no connection: the server's notice that the peer's whole session
        /// ended. It must not be taken for the end of a connection that has one; that
        /// connection's own end follows, named.
        disconnect_token: Option<DisconnectToken>,
        /// Why the connection was closed, when it was closed on purpose (see
        /// [`DisconnectReason`](super::negotiation::reason::DisconnectReason)). The server
        /// rebuilds this signal rather than relaying its bytes, and copies the reason across.
        reason: Option<super::negotiation::reason::DisconnectReason>,
    },
    DisconnectUDP {
        peer_conn_type: PeerConnectionType,
        disconnect_token: Option<DisconnectToken>,
    },
    // This is used for the mailbox
    BroadcastConnected {
        session_cid: u64,
        group_broadcast: GroupBroadcast,
    },
    PostFileUploadRequest {
        peer_conn_type: PeerConnectionType,
        object_metadata: VirtualObjectMetadata,
        ticket: Ticket,
    },
    AcceptFileUploadRequest {
        peer_conn_type: PeerConnectionType,
        ticket: Ticket,
    },
    GetRegisteredPeers {
        peer_conn_type: ClientConnectionType,
        response: Option<PeerResponse>,
        limit: Option<i32>,
    },
    GetMutuals {
        v_conn_type: ClientConnectionType,
        response: Option<PeerResponse>,
    },
    SignalError {
        ticket: Ticket,
        error: String,
        peer_connection_type: PeerConnectionType,
    },
    DeregistrationSuccess {
        peer_conn_type: PeerConnectionType,
    },
    SignalReceived {
        ticket: Ticket,
    },
    #[doc(hidden)]
    Kex {
        peer_conn_type: PeerConnectionType,
        kex_payload: KeyExchangeProcess,
        /// `PROTOCOL_VERSION` of the peer that built this key-exchange stage. The server relays
        /// it unchanged; the receiving peer refuses a version it does not take part with
        /// (`version_gate`).
        sender_protocol_version: u32,
        /// The offers of both peers and the plan the server stamped (see `kex_path`).
        path: Option<super::kex_path::KexPath>,
        /// The sender's identity signature over this stage's transcript (see `kex_auth`), on
        /// Stage0 and Stage1, when its account has an identity key. The server relays it
        /// unchanged.
        auth: Option<super::kex_auth::KexAuth>,
    },
    /// WebRTC signaling relay (SDP offer/answer + ICE candidates).
    /// Used by WASM peers to establish DataChannel P2P connections.
    WebRtcSignaling {
        peer_conn_type: PeerConnectionType,
        payload: super::peer_crypt::WebRtcSignalingPayload,
    },
    /// Post-quantum sign-in management between a client and its server (see
    /// `proto::pq_sign_in::manage`).
    SignInManagement {
        session_cid: u64,
        message: citadel_user::auth::pq::messages::ManagementMessage,
    },
}

// Channel packets don't get decrypted/encrypted at the central node; only at the endpoints
#[derive(Debug, Serialize, Deserialize, Clone)]
pub enum ChannelPacket {
    // payload
    Message(Vec<u8>),
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[allow(variant_size_differences)]
pub enum PeerResponse {
    Ok(Option<String>),
    Accept(Option<String>),
    Decline,
    Err(Option<String>),
    Disconnected(String),
    Group(GroupBroadcast),
    None,
    ServerReceivedRequest,
    Timeout,
    RegisteredCids(Vec<Option<PeerInfo>>, Vec<bool>),
}

impl PeerResponse {
    /// no allocation occurs
    pub const fn empty_registered() -> PeerResponse {
        PeerResponse::RegisteredCids(Vec::new(), Vec::new())
    }
}

pub type Username = String;

impl From<PeerSignal> for Vec<u8> {
    fn from(val: PeerSignal) -> Self {
        val.serialize_to_vector().unwrap()
    }
}

#[derive(Serialize, Deserialize, Debug)]
pub enum MailboxTransfer {
    Signals(Vec<PeerSignal>),
}

impl From<Vec<PeerSignal>> for MailboxTransfer {
    fn from(signals: Vec<PeerSignal>) -> Self {
        MailboxTransfer::Signals(signals)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use citadel_crypt::ratchets::stacked::StackedRatchet;
    use citadel_io::tokio;
    use citadel_user::account_manager::AccountManager;
    use citadel_user::backend::BackendType;

    async fn make_peer_layer() -> CitadelNodePeerLayer<StackedRatchet> {
        let acc = AccountManager::<StackedRatchet, StackedRatchet>::new(
            BackendType::InMemory,
            None,
            None,
            None,
        )
        .await
        .unwrap();
        CitadelNodePeerLayer::new(acc.get_persistence_handler().clone())
    }

    fn post_connect_signal(from: u64, to: u64, ticket: Ticket) -> PeerSignal {
        PeerSignal::PostConnect {
            peer_conn_type: PeerConnectionType::LocalGroupPeer {
                session_cid: from,
                peer_cid: to,
            },
            ticket_opt: Some(ticket),
            invitee_response: None,
            session_security_settings: crate::prelude::SessionSecuritySettingsBuilder::default()
                .build()
                .unwrap(),
            udp_mode: Default::default(),
            session_password: None,
        }
    }

    fn kex_stage2(sender_protocol_version: u32) -> PeerSignal {
        PeerSignal::Kex {
            peer_conn_type: PeerConnectionType::LocalGroupPeer {
                session_cid: 1,
                peer_cid: 2,
            },
            kex_payload: KeyExchangeProcess::Stage2(7, None, true),
            sender_protocol_version,
            path: None,
            auth: None,
        }
    }

    fn sender_version_and_sync_time(signal: PeerSignal) -> (u32, i64) {
        match signal {
            PeerSignal::Kex {
                kex_payload: KeyExchangeProcess::Stage2(sync_time, _, _),
                sender_protocol_version,
                ..
            } => (sender_protocol_version, sync_time),
            other => panic!("not a Stage2 Kex: {other:?}"),
        }
    }

    #[test]
    fn a_kex_carries_its_senders_protocol_version() {
        let version = *crate::constants::PROTOCOL_VERSION;
        let bytes = kex_stage2(version).serialize_to_vector().unwrap();
        let signal = PeerSignal::deserialize_from_vector(&bytes).unwrap();
        assert_eq!(sender_version_and_sync_time(signal), (version, 7));
    }

    /// A key exchange encoded without the sender's version (the layout before the field) does
    /// not parse: there is no "unknown version" to fall back on. The full encoding is the
    /// control, and parses (above).
    #[test]
    fn a_kex_without_its_senders_version_is_refused() {
        let bytes = kex_stage2(*crate::constants::PROTOCOL_VERSION)
            .serialize_to_vector()
            .unwrap();
        // The version occupies four bytes, followed by one byte each of an absent path and an
        // absent signature.
        let without_version = &bytes[..bytes.len() - 6];
        assert!(PeerSignal::deserialize_from_vector(without_version).is_err());
        assert!(PeerSignal::deserialize_from_vector(&bytes).is_ok());
    }

    /// Consuming a `PostConnect` response (the establishment commitment) must atomically purge
    /// the pair's leftover pending postings — the double-forwarded/tiebreaker-voided companions
    /// of the same attempt — so a subsequent *simultaneous* reconnect cannot match stale state
    /// in `check_simultaneous_connect`. Deterministic (no timing).
    #[citadel_io::tokio::test]
    async fn establishment_supersedes_pair_leftover_postings() {
        let peer_layer = make_peer_layer().await;
        let (a, b) = (111u64, 222u64);
        let (ticket_a, ticket_b) = (Ticket(7), Ticket(8));

        let mut inner = peer_layer.inner.write().await;

        // Both inits double-forwarded: postings for a->b AND b->a are pending.
        {
            let mut shared = inner.inner.write();
            let key_a = shared
                .delay_queue
                .insert((a, ticket_a), std::time::Duration::from_secs(65));
            shared.observed_postings.entry(a).or_default().insert(
                ticket_a,
                TrackedPosting::new(
                    post_connect_signal(a, b, ticket_a),
                    key_a,
                    Crossing::Open,
                    citadel_user::device_cert::FIRST_DEVICE,
                    |_| {},
                ),
            );
            let key_b = shared
                .delay_queue
                .insert((b, ticket_b), std::time::Duration::from_secs(65));
            shared.observed_postings.entry(b).or_default().insert(
                ticket_b,
                TrackedPosting::new(
                    post_connect_signal(b, a, ticket_b),
                    key_b,
                    Crossing::Open,
                    citadel_user::device_cert::FIRST_DEVICE,
                    |_| {},
                ),
            );
        }

        // b's accept of a's request consumes a's posting = establishment...
        assert!(inner
            .remove_answered_posting(a, ticket_a, b, Answer::Accepts)
            .is_some());

        // ...and the voided companion (b's own init) is gone with it, atomically.
        assert_eq!(inner.check_simultaneous_connect(a, b), None);
        assert_eq!(inner.check_simultaneous_connect(b, a), None);
    }

    /// Cleanup must not touch postings for an unrelated peer pair.
    #[citadel_io::tokio::test]
    async fn purge_leaves_other_pairs_untouched() {
        let peer_layer = make_peer_layer().await;
        let (a, b, c) = (111u64, 222u64, 333u64);
        let ticket_ab = Ticket(7);
        let ticket_ac = Ticket(9);

        let mut inner = peer_layer.inner.write().await;
        {
            let mut shared = inner.inner.write();
            let k1 = shared
                .delay_queue
                .insert((a, ticket_ab), std::time::Duration::from_secs(3600));
            let k2 = shared
                .delay_queue
                .insert((a, ticket_ac), std::time::Duration::from_secs(3600));
            let postings = shared.observed_postings.entry(a).or_default();
            postings.insert(
                ticket_ab,
                TrackedPosting::new(
                    post_connect_signal(a, b, ticket_ab),
                    k1,
                    Crossing::Open,
                    citadel_user::device_cert::FIRST_DEVICE,
                    |_| {},
                ),
            );
            postings.insert(
                ticket_ac,
                TrackedPosting::new(
                    post_connect_signal(a, c, ticket_ac),
                    k2,
                    Crossing::Open,
                    citadel_user::device_cert::FIRST_DEVICE,
                    |_| {},
                ),
            );
        }

        // Disconnect a<->b only.
        inner.remove_pending_post_connect_owned_by(a, b);

        // a<->b purged, a<->c preserved.
        assert_eq!(inner.check_simultaneous_connect(b, a), None);
        assert_eq!(inner.check_simultaneous_connect(c, a), Some(ticket_ac));
    }

    /// REGRESSION (release-mode reconnect wedge): a late Disconnect from one client must NOT
    /// purge the OTHER client's fresh pending PostConnect for the pair — the two clients'
    /// streams interleave arbitrarily, and deleting the peer's posting destroys the routing
    /// anchor of the in-flight reconnect handshake (no PeerChannelCreated -> the peer's
    /// `connect_to_peer` times out after 60s). Deterministic (no timing).
    #[citadel_io::tokio::test]
    async fn late_disconnect_from_one_side_leaves_peers_fresh_posting() {
        let peer_layer = make_peer_layer().await;
        let (a, b) = (111u64, 222u64);
        let ticket_b = Ticket(42);

        let mut inner = peer_layer.inner.write().await;

        // b already posted its next reconnect attempt (b -> a).
        {
            let mut shared = inner.inner.write();
            let key = shared
                .delay_queue
                .insert((b, ticket_b), std::time::Duration::from_secs(65));
            shared.observed_postings.entry(b).or_default().insert(
                ticket_b,
                TrackedPosting::new(
                    post_connect_signal(b, a, ticket_b),
                    key,
                    Crossing::Open,
                    citadel_user::device_cert::FIRST_DEVICE,
                    |_| {},
                ),
            );
        }

        // A late cleanup Disconnect from a (queued channel-drop signal) is processed now. The
        // Disconnect arm performs NO posting purge (client request queues do not guarantee wire
        // order, so a straggler could otherwise delete an in-flight reconnect's posting): b's
        // fresh posting must survive untouched.
        assert_eq!(inner.check_simultaneous_connect(a, b), Some(ticket_b));

        // b's own next initiation supersedes it (self-supersede path — safe because it runs
        // synchronously in b's own init processing).
        inner.remove_pending_post_connect_owned_by(b, a);
        assert_eq!(inner.check_simultaneous_connect(a, b), None);
    }
}

#[cfg(test)]
#[path = "peer_layer_incarnation_tests.rs"]
mod incarnation_tests;

#[cfg(all(test, not(target_family = "wasm")))]
#[path = "peer_layer_bounds_tests.rs"]
mod bounds_tests;

#[cfg(all(test, not(target_family = "wasm")))]
#[path = "peer_layer_crossing_tests.rs"]
mod crossing_tests;
