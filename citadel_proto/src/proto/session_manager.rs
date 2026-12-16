//! # Session Manager for Citadel Protocol
//!
//! The Session Manager is responsible for handling and maintaining stateful connections between peers
//! in the Citadel Protocol. It manages both client-server and peer-to-peer connections, handling
//! session establishment, maintenance, and termination.
//!
//! ## Features
//!
//! * Session lifecycle management (creation, maintenance, termination)
//! * Handles both provisional and established connections
//! * Manages peer-to-peer communication and group broadcasts
//! * Supports secure file transfers with configurable security levels
//! * Implements connection upgrades from provisional to full sessions
//! * Provides message group functionality for group communications
//! * Handles virtual connections and connection state transitions
//! * Supports both UDP and TCP transport protocols
//!
//! ## Important Notes
//!
//! * Session management is thread-safe and handles concurrent connections
//! * Sessions are identified by unique CIDs (Connection IDs)
//! * Provisional connections are temporary and must be upgraded to full sessions
//! * Clean shutdown procedures ensure proper resource cleanup
//! * Implements timeout mechanisms for connection management
//!
//! ## Related Components
//!
//! * `CitadelSession`: Handles individual session state and operations
//! * `HyperNodePeerLayer`: Manages peer-to-peer communications
//! * `GroupBroadcast`: Implements group messaging functionality
//! * `PeerSignal`: Handles peer-to-peer signaling
//! * `NodeRemote`: Manages remote node connections
//! * `packet_processor`: Processes various packet types
//! * `AccountManager`: Manages user authentication and credentials
//!

use crate::proto::sealable::Sealable;
use crate::proto::session_map::{AdmissionTarget, DeviceTarget, SessionKey, SessionMap};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;

use crate::proto::connect_credentials::ConnectCredentials;
use crate::proto::link::{C2sEstablisher, C2sPath, LinkManagerMode};
use crate::proto::misc::local_rebind::LocalRebinder;
use crate::proto::misc::panic_future::catch_panic;
use crate::proto::misc::platform_ops::PlatformOps;
use citadel_crypt::ratchets::Ratchet;
use citadel_io::ServerMode;
use citadel_io::WebSocketEndpoint;
use citadel_io::{error, ErrorCode};
use citadel_link::{CloseReason, ShutdownReason};
use citadel_user::account_manager::AccountManager;
use citadel_user::auth::proposed_credentials::ProposedCredentials;
use citadel_user::prelude::{ConnectProtocol, UserIdentifierExt};
use citadel_wire::hypernode_type::NodeType;
use citadel_wire::nat_identification::NatType;
use netbeam::time_tracker::TimeTracker;

use crate::auth::AuthenticationRequest;
use crate::constants::{DO_CONNECT_EXPIRE_TIME_MS, KEEP_ALIVE_TIMEOUT_NS};
use crate::error::NetworkError;
use crate::macros::{FutureRequirements, SyncContextRequirements};
use crate::prelude::{ConnectionInfo, Disconnect, SessionInfo};
use crate::proto::disconnect_tracker::DisconnectSignalTracker;
use crate::proto::endpoint_crypto_accessor::EndpointCryptoAccessor;
use crate::proto::node_result::NodeResult;
use crate::proto::outbound_sender::UnboundedSender;
use crate::proto::packet_crafter::peer_cmd::C2S_IDENTITY_CID;
use crate::proto::packet_processor::includes::{Duration, Instant};
use crate::proto::packet_processor::peer::group_broadcast::GroupBroadcast;
use crate::proto::packet_processor::PrimaryProcessorResult;
use crate::proto::peer::group_commit_gate::Settled;
use crate::proto::peer::group_invitees::Invited;
use crate::proto::peer::group_relay::GroupBroadcastTargets;
use crate::proto::peer::peer_layer::{
    Answer, CitadelNodePeerLayer, CitadelNodePeerLayerInner, Crossing, PeerConnectionType,
    PeerResponse, PeerSignal,
};
use crate::proto::provisional_reservation::ProvisionalReservation;
use crate::proto::remote::{NodeRemote, Ticket};
use crate::proto::session::{
    CitadelSession, ClientOnlySessionInitSettings, HdpSessionInitMode,
    ServerOnlySessionInitSettings, SessionInitParams, SessionState,
};
use crate::proto::session_ledger::SessionLedger;
use crate::proto::session_resume::{self, EndedSessions, ResumeToken, ResumeTokens};
use crate::proto::session_resume_store;
use crate::proto::state_container::{VirtualConnectionType, VirtualTargetType};
use citadel_crypt::scramble::streaming_crypt_scrambler::ObjectSource;
use citadel_io::tokio::sync::broadcast::Sender;
use citadel_types::crypto::{PreSharedKey, SecurityLevel};
use citadel_types::proto::ConnectMode;
use citadel_types::proto::SessionSecuritySettings;
use citadel_types::proto::TransferType;
use citadel_types::proto::{
    ClientConnectionType, GroupMemberAlterMode, GroupPosition, MemberState, MessageGroupKey,
    MessageGroupOptions, UdpMode,
};

define_outer_struct_wrapper!(CitadelSessionManager, HdpSessionManagerInner, <R: Ratchet, T: PlatformOps>, <R, T>);

/// What identifies an in-flight (provisional) connection. The remote address alone is not enough
/// for a server reached by WebSocket URL: every server behind an HTTP edge shares the edge's
/// address, and one client may be connecting to several of them at once (one agent, two hosted
/// workspaces). Such a connection is keyed by its URL as well; every other one by address alone.
///
/// A client's attempt also names its account. One node may sign two accounts in to one server
/// at once (two windows, two accounts, one agent), and keyed by the server alone the second was
/// refused while the first was in flight. Two attempts for the same account still collide. A
/// server's entry names no account: its key's address is the client's, unique per connection.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ProvisionalKey {
    pub addr: SocketAddr,
    pub endpoint: Option<WebSocketEndpoint>,
    pub account: Option<String>,
}

impl ProvisionalKey {
    /// A server's key for an incoming connection.
    pub fn new(addr: SocketAddr, endpoint: Option<WebSocketEndpoint>) -> Self {
        Self {
            addr,
            endpoint,
            account: None,
        }
    }

    /// A client's key for `account`'s registration or sign-in.
    pub fn for_account(
        addr: SocketAddr,
        endpoint: Option<WebSocketEndpoint>,
        account: String,
    ) -> Self {
        Self {
            addr,
            endpoint,
            account: Some(account),
        }
    }
}

/// Used for handling stateful connections between two peer
#[allow(clippy::type_complexity)]
pub struct HdpSessionManagerInner<R: Ratchet, T: PlatformOps> {
    local_node_type: NodeType,
    /// Admitted sessions by account and device: a server holds one per signed-in device, a
    /// client one per account (see `session_map`).
    pub(crate) sessions: SessionMap<(Sender<()>, CitadelSession<R, T>)>,
    pub(crate) account_manager: AccountManager<R, R>,
    pub(crate) hypernode_peer_layer: CitadelNodePeerLayer<R>,
    server_remote: Option<NodeRemote<R>>,
    incoming_cxn_count: usize,
    /// Connections which have no implicated CID go herein. They are strictly expected to be
    /// in the state of NeedsRegister. Once they leave that state, they are eventually polled
    /// by the [CitadelSessionManager] and thereafter placed inside an appropriate session
    pub provisional_connections:
        HashMap<ProvisionalKey, (Instant, Sender<()>, CitadelSession<R, T>)>,
    /// Reserves a CID the instant an incoming connection is cleared to proceed, closing the window
    /// between `can_proceed_with_new_incoming_connection` and the SYN commit (which is when the
    /// provisional connection first becomes findable by CID). Without this, two SYNs for the same
    /// CID arriving on different sockets could both pass the check and race to commit. Entries are
    /// released on commit/failure and auto-expire as a safety net so a dropped attempt cannot
    /// permanently block the CID.
    provisional_cid_reservations: HashMap<SessionKey, Instant>,
    /// Client side: provisional keys whose connect is between admission and registration in
    /// `provisional_connections` (see `provisional_reservation`).
    pub(crate) provisional_reservations: HashMap<ProvisionalKey, Ticket>,
    kernel_tx: UnboundedSender<NodeResult<R>>,
    time_tracker: TimeTracker,
    /// Every session this node holds in memory, until its last handle drops.
    ledger: SessionLedger,
    client_config: T::ClientConfig,
    stun_servers: citadel_wire::stun_servers::StunServers,
    turn_servers: Option<Vec<crate::proto::session::TurnServerConfig>>,
    direct_path: crate::proto::peer::direct_probe::DirectPathPolicy,
    /// The most security layers this node builds a link with (see [`MaxSecurityLevel`]).
    max_security_level: citadel_types::crypto::MaxSecurityLevel,
    /// Where this node gets each account's RE-VFS key; `None` when it was given none.
    revfs_keys: Option<citadel_crypt::revfs_seal::RevfsKeys>,
    p2p_kex_identity: Option<crate::proto::peer::kex_auth::P2pKexIdentities>,
    /// Tracks disconnect signals to ensure at most 1 per session/peer
    disconnect_tracker: DisconnectSignalTracker,
    /// A server's limits and the state they keep (see [`ServerLoad`]).
    server_load: Option<ServerLoad>,
    /// Client side: each account's latest resume token, kept after its session ends.
    resume_tokens: ResumeTokens,
    /// Server side: each CID's last ended session's resume token, for admission's grace.
    ended_sessions: EndedSessions,
    /// When this node started: a session live when the previous run stopped ended by then
    /// (see `session_resume_store`).
    started: Instant,
    /// The node's client-role QUIC endpoints, shared with its remote's `rebind_local`.
    local_rebinder: LocalRebinder,
    /// This node's traffic by class, counted by every session's streams.
    traffic: crate::proto::traffic::NodeTraffic,
    /// How this node keeps its links (`proto::link`).
    link_mode: LinkManagerMode,
    direct_transports: crate::proto::peer::webrtc_path::transports::DirectTransports,
    /// Server side, when managed: each session's reattach state (`proto::link::reattach`).
    pub(crate) reattach_holds: Option<crate::proto::link::reattach::ReattachHolds>,
}

use crate::proto::server_limits::{admit_provisional, ServerLoad};

/// The reason given to a login refused because the server already holds a session for the account.
pub(crate) const SESSION_ALREADY_CONNECTED: &str = "Session Already Connected, or, is in the process of disconnection and an earlier connection attempt beat this connection. Not allowing this connection";

/// How long an authenticated `force_login` waits for the session it displaces to finish its
/// teardown before removing it from the map regardless. Matches the wait for a disconnecting
/// session in [`CitadelSessionManager::can_proceed_with_new_incoming_connection`].
const DISPLACED_SESSION_STOP_TIMEOUT: Duration = Duration::from_secs(5);

/// The server's answer to an incoming SYN for a CID, before the SYN is authenticated.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CidAdmission {
    /// No session holds the CID; it is now reserved for this attempt.
    Free,
    /// A connected session holds the CID; the CID is reserved for this attempt, which may only
    /// proceed if its authenticated SYN requests `force_login`.
    HeldByConnectedSession,
    /// Another attempt for the CID is in flight, or (client side) a session exists.
    Refused,
}

/// How long a session that was told to stop may take to drop before it is given up on: a new
/// connection for its CID waits this long, and so does `abandon_session`.
pub(crate) const SESSION_DROP_GRACE: Duration = Duration::from_secs(5);

/// Safety-net lifetime for a provisional CID reservation. Reservations are released explicitly on
/// SYN commit and on connection failure; this bounds how long an unexpectedly-dropped attempt can
/// block a CID. It only needs to outlive the (fast) window between clearing `can_proceed` and the
/// SYN commit that associates the CID with the provisional connection.
const PROVISIONAL_CID_RESERVATION_TTL: Duration = Duration::from_secs(30);

impl<R: Ratchet, T: PlatformOps> CitadelSessionManager<R, T> {
    /// Creates a new [SessionManager] which handles individual connections
    #[expect(
        clippy::too_many_arguments,
        reason = "each is one part of the node the manager is built from"
    )]
    pub fn new(
        link_mode: LinkManagerMode,
        direct_transports: crate::proto::peer::webrtc_path::transports::DirectTransports,
        local_node_type: NodeType,
        kernel_tx: UnboundedSender<NodeResult<R>>,
        account_manager: AccountManager<R, R>,
        time_tracker: TimeTracker,
        client_config: T::ClientConfig,
        stun_servers: citadel_wire::stun_servers::StunServers,
        turn_servers: Option<Vec<crate::proto::session::TurnServerConfig>>,
        direct_path: crate::proto::peer::direct_probe::DirectPathPolicy,
        max_security_level: citadel_types::crypto::MaxSecurityLevel,
        revfs_keys: Option<citadel_crypt::revfs_seal::RevfsKeys>,
        p2p_kex_identity: Option<crate::proto::peer::kex_auth::P2pKexIdentities>,
        server_load: Option<ServerLoad>,
    ) -> Self {
        let incoming_cxn_count = 0;
        let reattach_holds = link_mode
            .managed()
            .filter(|_| local_node_type.is_server())
            .map(crate::proto::link::reattach::ReattachHolds::new);
        let inner = HdpSessionManagerInner {
            ledger: SessionLedger::default(),
            hypernode_peer_layer: CitadelNodePeerLayer::new(
                account_manager.get_persistence_handler().clone(),
            ),
            server_remote: None,
            local_node_type,
            sessions: SessionMap::default(),
            incoming_cxn_count,
            account_manager,
            provisional_connections: HashMap::new(),
            provisional_cid_reservations: HashMap::new(),
            provisional_reservations: Default::default(),
            kernel_tx,
            time_tracker,
            client_config,
            stun_servers,
            turn_servers,
            direct_path,
            max_security_level,
            revfs_keys,
            p2p_kex_identity,
            disconnect_tracker: DisconnectSignalTracker::new(),
            resume_tokens: ResumeTokens::default(),
            ended_sessions: EndedSessions::default(),
            started: Instant::now(),
            local_rebinder: LocalRebinder::new(),
            traffic: Default::default(),
            link_mode,
            direct_transports,
            server_load,
            reattach_holds,
        };

        Self::from(inner)
    }

    /// A server's limits and the state they keep; `None` on a node that is not a server.
    pub(crate) fn server_load(&self) -> Option<ServerLoad> {
        inner!(self).server_load.clone()
    }

    /// Loads the server remote, and gets the time tracker for the calling [CitadelNode]
    /// Used during the init stage
    pub(crate) fn load_server_remote_get_tt(&self, server_remote: NodeRemote<R>) -> TimeTracker {
        let mut this = inner_mut!(self);
        this.server_remote = Some(server_remote);
        this.time_tracker
    }

    /// How this node keeps its links.
    pub(crate) fn link_mode(&self) -> LinkManagerMode {
        inner!(self).link_mode.clone()
    }

    /// What this node opens a direct path to a peer on.
    pub(crate) fn direct_transports(
        &self,
    ) -> crate::proto::peer::webrtc_path::transports::DirectTransports {
        inner!(self).direct_transports
    }

    /// Returns the disconnect signal tracker for ensuring at most 1 disconnect signal
    /// per unique session/peer combination.
    pub(crate) fn disconnect_tracker(&self) -> DisconnectSignalTracker {
        inner!(self).disconnect_tracker.clone()
    }

    /// Determines if `target` is connected: one device's session on a server, which holds every
    /// signed-in device of an account at once, or the account's session on a client.
    /// `reserve`: when true (the server-side incoming-SYN path), the device is reserved on success
    /// so a concurrent SYN of the same device cannot also proceed; the reservation is released by the SYN handler on
    /// commit/failure. When false (the client-side outgoing-connect pre-check), this only *checks* for
    /// an existing/connecting session and never takes a reservation — taking one there would leak
    /// (nothing releases it) and block legitimate reconnects until the TTL expires.
    ///
    /// On the server path a firmly connected session does not refuse outright: it yields
    /// [`CidAdmission::HeldByConnectedSession`] (with the reservation taken), and the SYN handler
    /// refuses unless the authenticated SYN asks for `force_login`. The session itself is only
    /// displaced later, by [`Self::displace_session_for_authenticated_login`].
    pub async fn can_proceed_with_new_incoming_connection(
        &self,
        target: AdmissionTarget,
        reserve: bool,
    ) -> CidAdmission {
        let cid = target.cid();
        let await_for_drop_rx = {
            let mut this = inner_mut!(self);

            // Drop any reservations that have outlived the commit window (failed/abandoned attempts)
            // so a dropped SYN cannot permanently block the CID.
            this.provisional_cid_reservations
                .retain(|_, reserved_at| reserved_at.elapsed() < PROVISIONAL_CID_RESERVATION_TTL);

            let held = match target {
                AdmissionTarget::Device(key) => this.sessions.get(&key),
                AdmissionTarget::Account(cid) => this.sessions.sole(cid),
            };
            if let Some(sess) = held.map(|(_, sess)| sess).or_else(|| {
                this.provisional_connections
                    .values()
                    .find(|(_, _, sess)| target.covers(sess.session_cid.get(), sess.device.get()))
                    .map(|(_, _, sess)| sess)
            }) {
                let current_state = sess.state.get();
                if current_state == SessionState::Connected {
                    citadel_logging::warn!(target: "citadel", "Session {cid} is already connected");
                    // Session is firmly connected, and not in the process of disconnecting.
                    // Only an incoming SYN may go on to displace it, and only one at a time: a
                    // concurrent attempt for the same CID (reserved, or already provisional) wins.
                    let competing_attempt = target.reserved(&this.provisional_cid_reservations)
                        || this.provisional_connections.values().any(|(_, _, sess)| {
                            target.covers(sess.session_cid.get(), sess.device.get())
                        });
                    let AdmissionTarget::Device(key) = target else {
                        return CidAdmission::Refused;
                    };
                    if !reserve || competing_attempt {
                        return CidAdmission::Refused;
                    }
                    this.provisional_cid_reservations
                        .insert(key, Instant::now());
                    return CidAdmission::HeldByConnectedSession;
                }

                // If the session is not connected (implied per above), and, the session is not disconnecting, it is in the process of connecting
                if current_state != SessionState::Disconnecting {
                    citadel_logging::warn!(target: "citadel", "Session {cid} is already in the process of connecting (i.e., provisional)");
                    return CidAdmission::Refused;
                }

                // If the drop listener is already some, that means the session is in the process of disconnecting,
                // AND, another connection attempt is in progress. Since we were not the first to initiate the connection
                // we must yield to the earlier connection attempt and not allow this session to proceed.
                //
                // Note: Must not have a TOCTOU race condition here
                let (await_for_drop_tx, await_for_drop_rx) =
                    citadel_io::tokio::sync::oneshot::channel();
                if sess
                    .drop_listener
                    .atomic_set_if_none(await_for_drop_tx)
                    .is_some()
                {
                    citadel_logging::warn!(target: "citadel", "Session {cid} is already in the process of disconnecting, however, must yield to earlier connection attempt");
                    return CidAdmission::Refused;
                }

                await_for_drop_rx
            } else {
                // No live or provisional session for this CID. On the server incoming-SYN path,
                // guard against a concurrent SYN for the same CID (on another socket) that has not
                // yet committed: if it already reserved the CID, yield to it; otherwise reserve and
                // proceed. The client outgoing path (reserve == false) only checks and never reserves.
                if let (true, AdmissionTarget::Device(key)) = (reserve, target) {
                    if this.provisional_cid_reservations.contains_key(&key) {
                        citadel_logging::warn!(target: "citadel", "A concurrent connection attempt for {cid} is already in progress; yielding");
                        return CidAdmission::Refused;
                    }
                    this.provisional_cid_reservations
                        .insert(key, Instant::now());
                }
                return CidAdmission::Free;
            }
        };

        // Session exists, but, if it's in the process of disconnecting, we wait for it to disconnect by polling and/or waiting for the drop listener to be dropped
        let wait_for_drop = async move {
            citadel_logging::debug!(target: "citadel", "🔄 Session attempt for {cid} is awaiting for clean disconnection of prior connection");
            let _ = await_for_drop_rx.await;
        };

        // Timeout after 5s to ensure we don't wait indefinitely. We brute force disconnect the session if it doesn't disconnect within the timeout.
        let timeout = async move {
            citadel_io::time::sleep(SESSION_DROP_GRACE).await;
        };

        // Wait for the session to disconnect or timeout
        citadel_io::tokio::select! {
            _ = wait_for_drop => CidAdmission::Free,
            _ = timeout => {
                citadel_logging::warn!(target: "citadel", "Session attempt for {cid} failed to disconnect within the timeout. Force clearing");
                let _ = inner_mut!(self).stop_and_forget(target);
                CidAdmission::Free
            },
        }
    }

    /// Called at connect STAGE0 once the incoming login for `cid` has fully authenticated, and
    /// before it is admitted. If the server still holds another session for `cid` — typically one
    /// whose client vanished without a FIN or RST reaching this side, so it looks connected until
    /// the keep-alive expires — that session is stopped and its teardown awaited, so its peers
    /// receive the ordinary disconnect signal before the new session registers.
    ///
    /// `force_login` is the client's own, authenticated request (carried in its SYN), and
    /// `presented` the resume token it sent at STAGE0. Unless it forces, or the token shows the
    /// existing session to be this same client's (see `session_resume`), that session is left
    /// untouched and the login is refused.
    ///
    /// Returns `Err(reason)` when the login must be refused.
    pub(crate) async fn displace_session_for_authenticated_login(
        &self,
        key: SessionKey,
        force_login: bool,
        presented: Option<&ResumeToken>,
    ) -> Result<(), &'static str> {
        let cid = key.cid;
        let (displaced, stopped, why) = {
            let this = inner!(self);
            // Only this device's own session is displaced: another device of the account is
            // admitted alongside it, with its own crypto.
            let Some((_, existing)) = this.sessions.get(&key) else {
                return Ok(());
            };
            let held = existing.resume.get();
            let Some(why) = session_resume::displacement(force_login, &held, presented) else {
                return Err(SESSION_ALREADY_CONNECTED);
            };
            let (stopped_tx, stopped_rx) = citadel_io::tokio::sync::oneshot::channel();
            if existing
                .drop_listener
                .atomic_set_if_none(stopped_tx)
                .is_some()
            {
                // Another login is already waiting on this session's teardown; it came first.
                return Err(SESSION_ALREADY_CONNECTED);
            }
            // Its teardown must not touch the account's state under the new session.
            existing.do_static_hr_refresh_atexit.set(false);
            (existing.clone(), stopped_rx, why)
        };

        citadel_logging::warn!(target: "citadel", "Session {cid} is displaced by a newer, authenticated login ({why:?})");
        displaced.shutdown();

        if citadel_io::time::timeout(DISPLACED_SESSION_STOP_TIMEOUT, stopped)
            .await
            .is_err()
        {
            citadel_logging::warn!(target: "citadel", "Displaced session {cid} did not stop within {DISPLACED_SESSION_STOP_TIMEOUT:?}; removing it from the session map");
            inner_mut!(self).clear_session(key, displaced.init_time);
        }

        Ok(())
    }

    /// The node's tracker of transports that can move to a new local address.
    pub(crate) fn local_rebinder(&self) -> LocalRebinder {
        inner!(self).local_rebinder.clone()
    }

    pub(crate) fn traffic(&self) -> crate::proto::traffic::NodeTraffic {
        inner!(self).traffic.clone()
    }

    /// Server side: whether `presented` shows this login to be the own client of a session
    /// for `cid` that was admitted already: the session held for `cid` was issued it (or
    /// resumed from it), or `cid`'s last session, which ended within the admission policy's
    /// grace, was issued it. What memory does not recognise, the backend's durable copy may,
    /// when this node restarted since (see `session_resume_store`). Consulted only to skip the
    /// admission check; it admits nothing.
    pub(crate) async fn resume_was_admitted(
        &self,
        key: SessionKey,
        presented: &ResumeToken,
    ) -> bool {
        let cid = key.cid;
        let (pers, grace, started) = {
            let this = inner!(self);
            let in_memory = this
                .sessions
                .get(&key)
                .is_some_and(|(_, held)| held.resume.get().is_own_client(Some(presented)))
                || this
                    .ended_sessions
                    .recognises(key, presented, Instant::now());
            if in_memory {
                return true;
            }
            let Some(policy) = this.account_manager.get_misc_settings().admission.clone() else {
                return false;
            };
            let pers = this.account_manager.get_persistence_handler().clone();
            (pers, policy.resume_grace(), this.started)
        };
        let stored = session_resume_store::lookup(&pers, cid, presented).await;
        let now_ms = session_resume_store::now_ms();
        match (stored, now_ms) {
            (Ok(Some(record)), Ok(now_ms)) => {
                record.within_grace(grace, now_ms, started, Instant::now())
            }
            (Ok(None), _) => false,
            (Err(err), _) | (_, Err(err)) => {
                log::error!(target: "citadel", "Unable to read {cid}'s stored resume token, so its login is asked the admission check: {err}");
                false
            }
        }
    }

    /// Client side: the resume token `cid`'s latest session was issued, if any.
    pub(crate) fn resume_token(&self, cid: u64) -> Option<ResumeToken> {
        inner!(self).resume_tokens.for_cid(cid)
    }

    /// Client side: records what `cid`'s connect SUCCESS issued (see `session_resume`), in memory
    /// and in the backend (`client_resume_store`).
    pub(crate) fn on_connect_success_resume_token(&self, cid: u64, issued: Option<ResumeToken>) {
        let pers = {
            let mut this = inner_mut!(self);
            this.resume_tokens.on_connect_success(cid, issued);
            this.account_manager.get_persistence_handler().clone()
        };
        spawn!(async move {
            if let Err(err) = crate::proto::client_resume_store::save(&pers, cid, issued).await {
                log::error!(target: "citadel", "Unable to store {cid}'s resume token; a restart before its next connect will not present it: {err}");
            }
        });
    }

    /// Client side: when memory holds no resume token for `cid` (this process started since its
    /// last connect), the one the backend kept.
    async fn restore_resume_token(&self, cid: u64) {
        if self.resume_token(cid).is_some() {
            return;
        }
        let pers = inner!(self)
            .account_manager
            .get_persistence_handler()
            .clone();
        match crate::proto::client_resume_store::load(&pers, cid).await {
            Ok(Some(token)) => {
                let mut this = inner_mut!(self);
                if this.resume_tokens.for_cid(cid).is_none() {
                    this.resume_tokens.on_connect_success(cid, Some(token));
                }
            }
            Ok(None) => {}
            Err(err) => {
                log::error!(target: "citadel", "Unable to read {cid}'s stored resume token: {err}")
            }
        }
    }

    /// Releases the provisional CID reservation taken by
    /// [`Self::can_proceed_with_new_incoming_connection`]. Called once the SYN has committed (the
    /// provisional connection is now findable by CID) or when the attempt fails, so the CID is not
    /// blocked longer than necessary. Idempotent.
    pub fn release_provisional_cid_reservation(&self, key: SessionKey) {
        let _ = inner_mut!(self).provisional_cid_reservations.remove(&key);
    }

    /// Called by the higher-level [CitadelNode] async writer loop
    /// `nid_local` is only needed in case a provisional id is needed.
    /// This is initiated by the local HyperNode's request to connect to an external server
    /// `proposed_credentials`: Must be Some if session_cid is None!
    #[allow(clippy::too_many_arguments)]
    pub async fn initiate_connection(
        &self,
        local_node_type: NodeType,
        local_nat_type: NatType,
        init_mode: HdpSessionInitMode,
        ticket: Ticket,
        connect_mode: Option<ConnectMode>,
        listener_underlying_proto: ServerMode<T>,
        udp_mode: Option<UdpMode>,
        keep_alive_timeout_ns: Option<i64>,
        security_settings: SessionSecuritySettings,
        default_client_config: &T::ClientConfig,
        cert_verification: citadel_io::CertVerification,
        session_password: PreSharedKey,
    ) -> Result<impl FutureRequirements<Output = Result<(), NetworkError>>, NetworkError> {
        let (session_manager, new_session, peer_addr, primary_stream) = {
            let session_manager_clone = self.clone();
            // Clone disconnect_tracker BEFORE acquiring inner lock to avoid
            // RefCell double-borrow panic during session construction
            let disconnect_tracker = self.disconnect_tracker();
            let journal = self
                .link_mode()
                .managed()
                .map(|links| links.policy().journal);

            let (
                login_deadline,
                remote,
                primary_stream,
                local_bind_addr,
                kernel_tx,
                account_manager,
                tt,
                hold,
                peer_addr,
                cnac,
                peer_only_connect_mode,
                proposed_credentials,
                peer_layer,
                stun_servers,
                turn_servers,
                direct_path,
                max_security_level,
                revfs_keys,
                p2p_kex_identity,
                provisional_key,
                reservation,
            ) = {
                let (
                    remote,
                    kernel_tx,
                    account_manager,
                    tt,
                    hold,
                    peer_addr,
                    cnac,
                    proposed_credentials,
                    peer_layer,
                    stun_servers,
                    turn_servers,
                    direct_path,
                    max_security_level,
                    revfs_keys,
                    p2p_kex_identity,
                    provisional_key,
                    reservation,
                ) = {
                    let (peer_addr, cnac, proposed_credentials, endpoint) = {
                        match &init_mode {
                            HdpSessionInitMode::Register(
                                peer_addr,
                                proposed_credentials,
                                endpoint,
                                _,
                                _,
                                _,
                            ) => (
                                *peer_addr,
                                None,
                                ConnectCredentials::Ready(proposed_credentials.clone()),
                                endpoint.clone(),
                            ),

                            // The device holds no account yet; the name is the one it joins.
                            HdpSessionInitMode::NewDevice(peer_addr, endpoint, ask) => (
                                *peer_addr,
                                None,
                                ConnectCredentials::Ready(ProposedCredentials::post_quantum(
                                    ask.username().to_string(),
                                    String::new(),
                                )),
                                endpoint.clone(),
                            ),

                            HdpSessionInitMode::Connect(auth_request) => match auth_request {
                                AuthenticationRequest::Passwordless {
                                    server_addr,
                                    username,
                                } => (
                                    *server_addr,
                                    None,
                                    ConnectCredentials::Ready(ProposedCredentials::transient(
                                        username.clone(),
                                    )),
                                    None,
                                ),

                                AuthenticationRequest::Credentialed { id, .. }
                                | AuthenticationRequest::SignIn { id, .. } => {
                                    let password = match auth_request {
                                        AuthenticationRequest::Credentialed {
                                            password, ..
                                        } => Some(password.clone()),
                                        AuthenticationRequest::SignIn { factors, .. } => {
                                            factors.password.clone()
                                        }
                                        AuthenticationRequest::Passwordless { .. } => None,
                                    };
                                    let acc_mgr = {
                                        let inner = inner!(self);
                                        inner.account_manager.clone()
                                    };

                                    let cnac = id
                                        .search(&acc_mgr)
                                        .await?
                                        .ok_or_else(|| error!(ErrorCode::SessionClientNotLoaded))?;
                                    let conn_info = cnac.get_connect_info();
                                    let peer_addr = conn_info.addr;
                                    let endpoint =
                                        crate::proto::misc::server_endpoint_store::for_dial(
                                            &acc_mgr,
                                            cnac.get_cid(),
                                            peer_addr,
                                        )
                                        .await?;

                                    // Without a password (a key-only or recovery sign-in) there is
                                    // nothing to hash: the factors are proven before STAGE0. With
                                    // one, it is hashed while the connection is dialled.
                                    let proposed_credentials = match password {
                                        Some(password) => ConnectCredentials::Hash {
                                            cnac: cnac.clone(),
                                            password,
                                        },
                                        None => ConnectCredentials::Ready(
                                            ProposedCredentials::post_quantum(
                                                cnac.get_username(),
                                                cnac.auth_store().full_name().to_string(),
                                            ),
                                        ),
                                    };

                                    (peer_addr, Some(cnac), proposed_credentials, endpoint)
                                }
                            },
                        }
                    };

                    if let Some(cid) = cnac.as_ref().map(|c| c.get_cid()) {
                        self.restore_resume_token(cid).await;
                    }

                    // Wait for any disconnecting session to clean up before proceeding
                    if let Some(cid) = cnac.as_ref().map(|c| c.get_cid()) {
                        if self
                            .can_proceed_with_new_incoming_connection(
                                AdmissionTarget::Account(cid),
                                false,
                            )
                            .await
                            != CidAdmission::Free
                        {
                            return Err(error!(ErrorCode::SessionManagerSessionAlreadyExists, cid));
                        }
                    }

                    let mut this = inner_mut!(self);
                    let hold = this.ledger.hold();
                    let remote = this.server_remote.clone().unwrap();
                    let kernel_tx = this.kernel_tx.clone();
                    let account_manager = this.account_manager.clone();
                    let tt = this.time_tracker;
                    let peer_layer = this.hypernode_peer_layer.clone();
                    let stun_servers = this.stun_servers.clone();
                    let turn_servers = this.turn_servers.clone();
                    let direct_path = this.direct_path;
                    let max_security_level = this.max_security_level;
                    let revfs_keys = this.revfs_keys.clone();
                    let p2p_kex_identity = this.p2p_kex_identity.clone();

                    let provisional_key = ProvisionalKey::for_account(
                        peer_addr,
                        endpoint,
                        proposed_credentials.username(),
                    );
                    if let Some((init_time, ..)) =
                        this.provisional_connections.get(&provisional_key)
                    {
                        // Localhost is already trying to connect. However, it's possible that the entry has expired,
                        // especially on IOS/droid where the background timer just stops completely
                        if init_time.elapsed() > DO_CONNECT_EXPIRE_TIME_MS {
                            // remove the entry, since it's expired anyways
                            let _ = this.provisional_connections.remove(&provisional_key);
                        } else {
                            return Err(error!(
                                ErrorCode::SessionManagerProvisionalConnectionExists,
                                peer_addr
                            ));
                        }
                    }
                    // Connects run concurrently: claimed here, in the same step as the check, so
                    // a second connect for this account is refused until this one registers.
                    let reservation = ProvisionalReservation::claim(
                        &mut this.provisional_reservations,
                        self,
                        &provisional_key,
                        ticket,
                    )
                    .ok_or_else(|| {
                        error!(
                            ErrorCode::SessionManagerProvisionalConnectionExists,
                            peer_addr
                        )
                    })?;

                    (
                        remote,
                        kernel_tx,
                        account_manager,
                        tt,
                        hold,
                        peer_addr,
                        cnac,
                        proposed_credentials,
                        peer_layer,
                        stun_servers,
                        turn_servers,
                        direct_path,
                        max_security_level,
                        revfs_keys,
                        p2p_kex_identity,
                        provisional_key,
                        reservation,
                    )
                };

                let peer_only_connect_mode =
                    ConnectProtocol::P2P(T::server_identity(&listener_underlying_proto));

                // Immediately before the dial: the server's deadline starts at its accept, after
                // this one. The password is hashed while the connection is dialled; neither is
                // needed by the other until the connect stage.
                let login_deadline = crate::proto::link::login_deadline(&self.link_mode());
                let (
                    C2sPath {
                        stream: primary_stream,
                        local_addr: local_bind_addr,
                    },
                    proposed_credentials,
                ) = futures::future::try_join(
                    C2sEstablisher::<T>::open_path(
                        default_client_config,
                        cert_verification,
                        peer_addr,
                        provisional_key.endpoint.clone(),
                        &self.local_rebinder(),
                    ),
                    proposed_credentials.resolve(),
                )
                .await?;
                (
                    login_deadline,
                    remote,
                    primary_stream,
                    local_bind_addr,
                    kernel_tx,
                    account_manager,
                    tt,
                    hold,
                    peer_addr,
                    cnac,
                    peer_only_connect_mode,
                    proposed_credentials,
                    peer_layer,
                    stun_servers,
                    turn_servers,
                    direct_path,
                    max_security_level,
                    revfs_keys,
                    p2p_kex_identity,
                    provisional_key,
                    reservation,
                )
            };

            //let peer_only_connect_mode = match listener_underlying_proto { UnderlyingProtocol::Tcp => ConnectProtocol::Tcp, UnderlyingProtocol::Tls(_, domain) => ConnectProtocol::Tls(domain) };
            let heal_dial = crate::proto::link::reattach::heal::HealDial {
                verification: cert_verification,
                endpoint: provisional_key.endpoint.clone(),
            };
            let client_only_settings = ClientOnlySessionInitSettings {
                heal_dial,
                init_mode,
                connect_mode,
                cnac,
                proposed_credentials,
                udp_mode: udp_mode.unwrap_or_default(),
                keep_alive_timeout_ns: keep_alive_timeout_ns.unwrap_or(KEEP_ALIVE_TIMEOUT_NS),
                security_settings,
                peer_only_connect_proto: peer_only_connect_mode,
            };

            let init_time = Instant::now();

            let session_init_params = SessionInitParams {
                local_nat_type,
                remote_peer: peer_addr,
                provisional_key: provisional_key.clone(),
                hold,
                citadel_remote: remote,
                local_bind_addr,
                local_node_type,
                kernel_tx,
                session_manager: session_manager_clone.clone(),
                account_manager,
                time_tracker: tt,
                init_ticket: ticket,
                client_config: default_client_config.clone(),
                hypernode_peer_layer: peer_layer,
                client_only_settings: Some(client_only_settings),
                stun_servers,
                turn_servers,
                direct_path,
                max_security_level,
                revfs_keys,
                p2p_kex_identity,
                init_time,
                login_deadline,
                journal,
                session_password,
                server_only_session_init_settings: None,
                disconnect_tracker,
            };

            let (stopper, new_session) = CitadelSession::new(session_init_params)?;

            let registered = {
                let mut this = inner_mut!(self);
                // An abort between the claim and here took the claim away; it may already have
                // let the next connect claim the key.
                let still_ours =
                    this.provisional_reservations.get(&provisional_key) == Some(&ticket);
                still_ours.then(|| {
                    this.provisional_connections
                        .insert(provisional_key, (init_time, stopper, new_session.clone()))
                })
            };
            let Some(lingering) = registered else {
                new_session.shutdown();
                return Err(error!(ErrorCode::LinkConnectAborted, peer_addr));
            };
            if let Some((_prev_conn_init_time, _stopper, lingering_session)) = lingering {
                // If the previous connection was not dropped, then we need to drop it
                log::warn!(target: "citadel", "Found a previous lingering connection to {peer_addr}. Dropping it ...");
                lingering_session.shutdown();
            }
            // Registered: the provisional entry itself now refuses a second connect.
            drop(reservation);

            (
                session_manager_clone,
                new_session,
                peer_addr,
                primary_stream,
            )
        };

        Ok(Box::pin(Self::execute_session_with_safe_shutdown(
            session_manager,
            new_session,
            peer_addr,
            primary_stream,
            None,
        )))
    }

    /// Ensures that the session is removed even if there is a technical error in the underlying stream
    /// TODO: Make this code less hacky, and make the removal process cleaner. Use RAII on HdpSessionInner?
    #[cfg_attr(feature = "localhost-testing", tracing::instrument(
        level = "trace",
        target = "citadel",
        skip_all,
        ret,
        err,
        fields(session_cid=new_session.session_cid.get(), is_server=new_session.is_server, peer_addr=peer_addr.to_string()
        )
    ))]
    pub(crate) async fn execute_session_with_safe_shutdown(
        session_manager: CitadelSessionManager<R, T>,
        new_session: CitadelSession<R, T>,
        peer_addr: SocketAddr,
        tcp_stream: T::Stream,
        preface: Option<crate::proto::link::reattach::frame::Preface>,
    ) -> Result<(), NetworkError> {
        log::trace!(target: "citadel", "Beginning pre-execution of session");
        let mut err = None;
        let init_time = new_session.init_time;
        let res = catch_panic(new_session.execute(tcp_stream, peer_addr, preface))
            .await
            .unwrap_or_else(|panic| {
                log::error!(target: "citadel", "Session to {peer_addr} panicked; tearing it down: {panic}");
                Err((NetworkError::msg(panic), new_session.session_cid.get()))
            });
        // Ends every task that waits on this session's stopper, whichever way the session ended.
        new_session.shutdown();

        match &res {
            Ok(cid_opt) | Err((_, cid_opt)) => {
                if let Some(cid) = *cid_opt {
                    //log::trace!(target: "citadel", "[safe] Deleting full connection from CID {} (IP: {})", cid, &peer_addr);
                    if let Some(token) = new_session.resume.get().issued() {
                        session_manager.reattach_released(cid, &token);
                    }
                    if let Some(key) = new_session.session_key() {
                        session_manager.clear_session(key, init_time);
                    }
                    session_manager
                        .clear_provisional_session(&new_session.provisional_key, init_time);
                } else {
                    //log::trace!(target: "citadel", "[safe] deleting provisional connection to {}", &peer_addr);
                    session_manager
                        .clear_provisional_session(&new_session.provisional_key, init_time);
                }
            }
        }

        if let Err(err_inner) = res {
            err = Some(err_inner.0);
        }

        let sess_mgr = inner!(session_manager);
        // the final step is to take all virtual conns inside the session, and remove them from other sessions
        let sess = new_session;

        let pers = sess.account_manager.get_persistence_handler().clone();
        let peer_layer = sess_mgr.hypernode_peer_layer.clone();
        let mut state_container = inner_mut_state!(sess.state_container);
        let admitted = sess.admitted.get();

        if let Some(cnac) = state_container.cnac.as_ref() {
            // we do not need to save here. When the ratchet is reloaded, it will be zeroed out anyways.
            // the only reason we call this is to ensure that FCM packets that get protected on their way out
            // don't cause false-positives on the anti-replay-attack container
            // Especially needed for FCM
            // The only time the static HR won't get refreshed if a lingering connection gets cleaned-up
            if admitted && sess.do_static_hr_refresh_atexit.get() {
                let _ = cnac.refresh_static_ratchet();
            }

            if cnac.is_transient() {
                // delete
                let cid = cnac.get_cid();
                let task = async move { pers.delete_cnac_by_cid(cid).await };
                spawn!(task);
                log::trace!(target: "citadel", "Deleting passwordless CNAC ...");
            }
        }

        // the following shutdown sequence is valid for only for the HyperLAN server
        // This final sequence alerts all CIDs in the network. A login that never got past
        // provisional has nothing to alert anyone about, and the account's peer-layer state
        // belongs to whichever session was admitted.
        if sess.is_server && admitted {
            // if the account was newly registered, it is possible that session_cid is none
            // if this is the case, ignore safe-shutdown of the session since no possible vconns
            // exist
            if let Some(session_cid) = sess.session_cid.get() {
                let timestamp = sess.time_tracker.get_global_time_ns();
                let security_level = state_container
                    .session_security_settings
                    .map(|r| r.security_level)
                    .unwrap_or(SecurityLevel::Standard);

                // Each step acts only while this session is still the cid's current one (see
                // `CitadelNodePeerLayer::admit`): a newer one admitted meanwhile owns the cid's
                // postings, watches and groups.
                let group_notifier = session_manager.clone();
                let time_tracker = sess.time_tracker;
                let incarnation = sess.init_time;
                let task = async move {
                    peer_layer
                        .on_session_shutdown(session_cid, incarnation)
                        .await?;
                    peer_layer
                        .drop_group_watches(session_cid, incarnation)
                        .await;
                    for settled in peer_layer
                        .commit_gate_session_ended(session_cid, incarnation)
                        .await
                    {
                        group_notifier.notify_commit_settled(
                            settled,
                            Ticket(0),
                            time_tracker.get_global_time_ns(),
                            security_level,
                        );
                    }
                    let dissolved = peer_layer
                        .on_owner_departure(session_cid, incarnation)
                        .await;
                    group_notifier
                        .notify_groups_dissolved(
                            dissolved,
                            time_tracker.get_global_time_ns(),
                            security_level,
                        )
                        .await;
                    peer_layer.retire(session_cid, incarnation);
                    Ok::<_, NetworkError>(())
                };

                spawn!(task);

                // Stop all UDP tasks before draining vconns to prevent race conditions
                for peer_id in state_container
                    .active_virtual_connections
                    .keys()
                    .cloned()
                    .collect::<Vec<_>>()
                {
                    state_container.remove_udp_channel(peer_id);
                }
                // Clear all KEM states to allow clean reconnection
                state_container.peer_kem_states.clear();

                state_container.active_virtual_connections.drain().for_each(|(peer_id, vconn)| {
                    let peer_cid = peer_id;
                    // toggling this off ensures that any higher-level channels are disabled
                    vconn.is_active.store(false, Ordering::SeqCst);
                    // The device at the other end of this route: a server forges every route
                    // between two sessions, and names both.
                    let peer = vconn.peer_device.map(|device| SessionKey::new(peer_cid, device));
                    if let (true, Some(peer)) = (peer_cid != session_cid && peer_cid != 0, peer) {
                        let vconn = vconn.connection_type;
                        if let VirtualConnectionType::LocalGroupPeer { session_cid: _, peer_cid: _ } = vconn {
                            if peer_cid != session_cid {
                                log::trace!(target: "citadel", "Alerting {peer_cid} that {session_cid} disconnected");
                                let peer_conn_type = PeerConnectionType::LocalGroupPeer {
                                    session_cid,
                                    peer_cid,
                                };
                                let signal = PeerSignal::Disconnect {
                                    peer_conn_type,
                                    disconnect_response: Some(PeerResponse::Disconnected(format!("{peer_cid} disconnected from {session_cid} forcibly"))),
                                    disconnect_token: None,
                                    reason: None,
                                };
                                if let Err(_err) = sess_mgr.send_signal_to_peer_direct(DeviceTarget::One(peer), |peer_ratchet| {
                                    super::packet_crafter::peer_cmd::craft_peer_signal(peer_ratchet, signal.clone(), Ticket(0), timestamp, security_level)
                                }) {
                                    //log::error!(target: "citadel", "Unable to send shutdown signal to {}: {:?}", peer_cid, err);
                                }

                                if let Some(peer_sess) = sess_mgr.sessions.get(&peer) {
                                    let peer_sess = &peer_sess.1;
                                    let mut peer_state_container = inner_mut_state!(peer_sess.state_container);
                                    // Remove the peer's vConn back to us ONLY if it is
                                    // the one WE forged.
                                    //
                                    // `active_virtual_connections` is keyed by CID, and a
                                    // CID outlives any one session: a cell-tower change or
                                    // a WiFi/cellular switch leaves this session lingering
                                    // while a replacement takes the same CID and
                                    // re-establishes P2P. Removing by CID alone deleted
                                    // whichever vConn was there -- including the
                                    // replacement's, which the peer had just started using.
                                    //
                                    // The same hazard was already recognised for
                                    // `peer_kem_states` on the very next line ("a new
                                    // reconnection may have already inserted fresh KEM
                                    // state") and fixed there only.
                                    //
                                    // Skipping the removal WHOLESALE whenever a replacement
                                    // exists is not the fix -- that was tried, and it left
                                    // genuinely dead vConns behind for the peer to use,
                                    // which surfaces as an AEAD failure with a stale ratchet
                                    // version. The vConn itself records which incarnation
                                    // forged it, so this compares rather than guesses.
                                    let forged_by_us = peer_state_container
                                        .active_virtual_connections
                                        .get(&session_cid)
                                        .map(|vconn| match vconn.peer_session_init_time {
                                            // Unstamped: a client-side vConn, or one forged
                                            // before this field existed. Removing is the
                                            // pre-existing behaviour and stays the default —
                                            // this guard exists to spare a REPLACEMENT, and
                                            // an unstamped vConn is not evidence of one.
                                            None => true,
                                            Some(forged_with) => forged_with == sess.init_time,
                                        })
                                        .unwrap_or(false);

                                    if forged_by_us {
                                        // Stop peer's UDP task before removing vconn
                                        peer_state_container.remove_udp_channel(session_cid);
                                        // NOTE: Do NOT remove peer_kem_states here — a new
                                        // reconnection may have already inserted fresh KEM state.
                                        if peer_state_container.active_virtual_connections.remove(&session_cid).is_none() {
                                            log::warn!(target: "citadel", "While dropping session {session_cid}, attempted to remove vConn to {peer_cid}, but peer did not have the vConn listed. Report to developers");
                                        }
                                    } else {
                                        log::info!(target: "citadel", "Leaving peer {peer_cid}'s vConn to {session_cid} intact: it was forged by a newer incarnation of that session, not by this one");
                                    }
                                }
                            }
                        }
                    }
                });
            }
        } else if !sess.is_server {
            // if we are ending a client session, we just need to ensure that the P2P streams go-down
            log::trace!(target: "citadel", "Ending any active P2P connections");
            //sess.queue_worker.signal_shutdown();
            state_container.end_connections();
        }

        let _ = state_container.fail_all_transfers("The session ended");
        drop(state_container);
        sess.drop_listener.set(None);

        if let Some(err) = err {
            Err(err)
        } else {
            Ok(())
        }
    }

    /// This future should be joined up higher at the [node] layer
    pub async fn run_peer_container(
        citadel_session_manager: CitadelSessionManager<R, T>,
    ) -> Result<(), NetworkError> {
        let peer_container = { inner!(citadel_session_manager).hypernode_peer_layer.clone() };
        peer_container.create_executor().await.await
    }

    /// When the primary port listener receives a new connection, the stream gets sent here for handling
    #[allow(unused_results)]
    pub fn process_new_inbound_connection(
        &self,
        local_bind_addr: SocketAddr,
        local_nat_type: NatType,
        peer_addr: SocketAddr,
        primary_stream: T::Stream,
        server_only_session_init_settings: ServerOnlySessionInitSettings,
    ) -> Result<impl FutureRequirements<Output = Result<(), NetworkError>>, NetworkError> {
        let this_dc = self.clone();
        // Clone disconnect_tracker BEFORE acquiring inner lock to avoid
        // RefCell double-borrow panic during session construction
        let disconnect_tracker = self.disconnect_tracker();
        let mut this = inner_mut!(self);
        let hold = this.ledger.hold();
        let remote = this.server_remote.clone().unwrap();
        let client_config = this.client_config.clone();
        let peer_layer = this.hypernode_peer_layer.clone();
        let stun_servers = this.stun_servers.clone();
        let turn_servers = this.turn_servers.clone();
        let direct_path = this.direct_path;
        let max_security_level = this.max_security_level;
        let revfs_keys = this.revfs_keys.clone();
        let p2p_kex_identity = this.p2p_kex_identity.clone();

        if let Some(load) = &this.server_load {
            // A server's own entries name no account; a client's own connects do.
            let held = this
                .provisional_connections
                .keys()
                .filter(|key| key.account.is_none())
                .map(|key| key.addr.ip());
            admit_provisional(&load.limits, peer_addr.ip(), held)?;
        }
        let local_node_type = this.local_node_type;
        let provisional_ticket = Ticket(this.incoming_cxn_count as _);
        this.incoming_cxn_count += 1;

        let init_time = Instant::now();

        let session_init_params = SessionInitParams {
            hold,
            local_nat_type,
            citadel_remote: remote,
            local_bind_addr,
            local_node_type,
            kernel_tx: this.kernel_tx.clone(),
            session_manager: self.clone(),
            account_manager: this.account_manager.clone(),
            time_tracker: this.time_tracker,
            remote_peer: peer_addr,
            provisional_key: ProvisionalKey::new(peer_addr, None),
            init_ticket: provisional_ticket,
            client_config,
            hypernode_peer_layer: peer_layer,
            client_only_settings: None,
            stun_servers,
            turn_servers,
            direct_path,
            max_security_level,
            revfs_keys,
            p2p_kex_identity,
            init_time,
            login_deadline: crate::proto::link::login_deadline(&this.link_mode),
            journal: this.link_mode.managed().map(|links| links.policy().journal),
            session_password: server_only_session_init_settings
                .declared_pre_shared_key
                .clone()
                .unwrap_or_default(),
            server_only_session_init_settings: Some(server_only_session_init_settings),
            disconnect_tracker,
        };

        let (stopper, new_session) = CitadelSession::new(session_init_params)?;
        this.provisional_connections.insert(
            ProvisionalKey::new(peer_addr, None),
            (init_time, stopper, new_session.clone()),
        );
        drop(this);

        Ok(this_dc.run_inbound(new_session, peer_addr, primary_stream))
    }

    /// dispatches an outbound command
    pub fn process_outbound_broadcast_command(
        &self,
        ticket: Ticket,
        session_cid: u64,
        command: GroupBroadcast,
    ) -> Result<(), NetworkError> {
        let this = inner!(self);
        if let Some(existing_session) = this.sessions.sole(session_cid) {
            inner_mut_state!(existing_session.1.state_container)
                .process_outbound_broadcast_command(ticket, &command, None)
        } else {
            Err(error!(
                ErrorCode::SessionManagerSessionNotFound,
                session_cid
            ))
        }
    }

    /// When the [CitadelNode] receives an outbound request, the request flows here. It returns where the packet must be sent to
    #[allow(clippy::too_many_arguments)]
    pub fn process_outbound_file(
        &self,
        ticket: Ticket,
        max_group_size: Option<usize>,
        source: Box<dyn ObjectSource>,
        session_cid: u64,
        virtual_target: VirtualTargetType,
        security_level: SecurityLevel,
        transfer_type: TransferType,
    ) -> Result<(), NetworkError> {
        let this = inner!(self);

        let local_encryption_level = None;

        if let Some(existing_session) = this.sessions.sole(session_cid) {
            existing_session.1.process_outbound_file(
                ticket,
                max_group_size,
                source,
                virtual_target,
                security_level,
                transfer_type,
                local_encryption_level,
                None,
                || {},
            )
        } else {
            Err(error!(
                ErrorCode::SessionManagerSessionNotFound,
                session_cid
            ))
        }
    }

    pub fn revfs_pull(
        &self,
        ticket: Ticket,
        session_cid: u64,
        v_conn: VirtualConnectionType,
        virtual_path: PathBuf,
        delete_on_pull: bool,
        security_level: SecurityLevel,
    ) -> Result<(), NetworkError> {
        let lock = inner!(self);
        if let Some((_, sess)) = lock.sessions.sole(session_cid) {
            sess.revfs_pull(ticket, v_conn, virtual_path, delete_on_pull, security_level)
        } else {
            Err(error!(
                ErrorCode::SessionManagerSessionNotFound,
                session_cid
            ))
        }
    }

    pub fn revfs_delete(
        &self,
        ticket: Ticket,
        session_cid: u64,
        v_conn: VirtualConnectionType,
        virtual_path: PathBuf,
        security_level: SecurityLevel,
    ) -> Result<(), NetworkError> {
        let lock = inner!(self);
        if let Some((_, sess)) = lock.sessions.sole(session_cid) {
            sess.revfs_delete(ticket, v_conn, virtual_path, security_level)
        } else {
            Err(error!(
                ErrorCode::SessionManagerSessionNotFound,
                session_cid
            ))
        }
    }

    /// Returns true if the process continued successfully
    pub fn initiate_update_entropy_bank_subroutine(
        &self,
        virtual_target: VirtualTargetType,
        ticket: Ticket,
    ) -> Result<(), NetworkError> {
        let session_cid = virtual_target.get_session_cid();
        let this = inner!(self);
        if let Some(sess) = this.sessions.sole(session_cid) {
            let sess = &sess.1;
            let mut state_container = inner_mut_state!(sess.state_container);
            state_container.initiate_rekey(virtual_target, Some(ticket))
        } else {
            Err(error!(
                ErrorCode::SessionManagerNotActiveSession,
                session_cid
            ))
        }
    }

    /// The NAT type session `key` reported at connect, while it is connected here.
    pub(crate) fn adjacent_nat_type_of(
        &self,
        key: SessionKey,
    ) -> Option<citadel_wire::nat_identification::NatType> {
        let this = inner!(self);
        this.sessions.get(&key)?.1.adjacent_nat_type.clone()
    }

    /// Stores (or clears) the TURN config the next P2P attempt with `peer_cid` will use.
    pub fn set_peer_turn_config(
        &self,
        session_cid: u64,
        peer_cid: u64,
        config: Option<citadel_wire::udp_traversal::turn_relay::TurnRelayConfig>,
    ) -> Result<(), NetworkError> {
        let this = inner!(self);
        let sess = &this
            .sessions
            .sole(session_cid)
            .ok_or_else(|| error!(ErrorCode::SessionManagerNotActiveSession, session_cid))?
            .1;
        let mut state_container = inner_mut_state!(sess.state_container);
        match config {
            Some(config) => state_container.peer_turn_configs.insert(peer_cid, config),
            None => state_container.peer_turn_configs.remove(&peer_cid),
        };
        Ok(())
    }

    /// Probes the server of `session_cid` now; the outcome reaches the kernel under `ticket` as
    /// [`NodeResult::ServerProbe`], an `Error` one when there is no such session.
    pub fn probe_server(&self, session_cid: u64, ticket: Ticket, timeout: std::time::Duration) {
        let session = inner!(self)
            .sessions
            .sole(session_cid)
            .map(|(_, sess)| sess.clone());
        match session {
            Some(session) => session.probe_server(ticket, timeout),
            None => {
                let result = crate::proto::server_probe::ServerProbeResult {
                    ticket,
                    session_cid,
                    outcome: crate::proto::server_probe::ServerProbeOutcome::Error(error!(
                        ErrorCode::ServerProbeNotConnected,
                        session_cid
                    )),
                };
                let _ = inner!(self)
                    .kernel_tx
                    .unbounded_send(NodeResult::ServerProbe(result));
            }
        }
    }

    /// Returns true if the process initiated successfully
    pub fn initiate_deregistration_subroutine(
        &self,
        session_cid: u64,
        connection_type: VirtualConnectionType,
        ticket: Ticket,
    ) -> Result<(), NetworkError> {
        let this = inner!(self);
        if let Some(sess) = this.sessions.sole(session_cid) {
            let sess = &sess.1;
            sess.initiate_deregister(connection_type, ticket)
        } else {
            Err(error!(
                ErrorCode::SessionManagerNotActiveSession,
                session_cid
            ))
        }
    }

    pub fn check_online_status(&self, users: &[u64]) -> Vec<bool> {
        let this = inner!(self);
        users
            .iter()
            .map(|user| this.sessions.contains_cid(*user))
            .collect()
    }

    /// Sends the command outbound. Returns true if sent, false otherwise
    /// In the case that this return false, further interaction should be avoided
    pub async fn dispatch_peer_command(
        &self,
        session_cid: u64,
        ticket: Ticket,
        peer_command: PeerSignal,
        security_level: SecurityLevel,
    ) -> Result<(), NetworkError> {
        let sess = {
            let this = inner!(self);
            if let Some(sess) = this.sessions.sole(session_cid) {
                sess.1.clone()
            } else {
                return Err(error!(
                    ErrorCode::SessionManagerDispatchSessionNotFound,
                    session_cid
                ));
            }
        };

        sess.dispatch_peer_command(ticket, peer_command, security_level)
            .await
    }

    /// Returns a list of active sessions
    pub fn get_active_sessions(&self) -> Vec<SessionInfo> {
        let this = inner!(self);
        this.sessions
            .iter()
            .map(|(key, session)| {
                let state = inner!(session.1.state_container);
                let connections = state
                    .active_virtual_connections
                    .iter()
                    .map(|(cid, connection)| {
                        let peer_cid = if *cid == 0 { None } else { Some(*cid) };
                        ConnectionInfo {
                            peer_cid,
                            connection_type: connection.connection_type,
                            latest_ratchet_version: connection
                                .get_endpoint_ratchet(None)
                                .map(|r| r.version())
                                .unwrap_or(0),
                            connected: connection.is_active.load(Ordering::Relaxed),
                            adjacent_nat_type: connection.adjacent_nat_type.clone(),
                        }
                    })
                    .collect();

                SessionInfo {
                    cid: key.cid,
                    connections,
                }
            })
            .collect()
    }

    /// This upgrades a provisional connection to a full connection. Returns true if the upgrade
    /// succeeded, false otherwise
    /// Adds the internal queues to the hypernode_peer_layer. This function thus MUST be called during the
    /// DO_CONNECT stage
    /// This will return false if the provisional connection was already removed. This can happen to really
    /// slow connections, or during background execution on android/ios
    pub fn upgrade_connection(&self, key: &ProvisionalKey, admitted_as: SessionKey) -> bool {
        let session_cid = admitted_as.cid;
        let mut this = inner_mut!(self);
        if let Some((_, stopper, session)) = this.provisional_connections.remove(key) {
            session.admitted.set(true);
            session.device.set(Some(admitted_as.device));
            this.hypernode_peer_layer
                .admit(session_cid, admitted_as.device, session.init_time);
            this.ended_sessions.on_session_admitted(admitted_as);
            if let Some(lingering_conn) = this.sessions.insert(admitted_as, (stopper, session)) {
                // sometimes (especially on cellular networks), when the network changes due to
                // changing cell towers (or between WIFI/Cellular modes), the session lingers
                // without cleaning itself up. It will automatically drop by itself, however,
                // sometimes when the client attempts to re-connect, the old session will still
                // be in place, and hence removing the old session when attempting to upgrade
                // from a provisional to a protected connection must be allowed. As such, issue a warning here,
                // then return true to allow the new connection to proceed instead of returning false
                // due to overlapping connection
                log::warn!(target: "citadel", "Cleaned up lingering session for {session_cid}");
                let prev_conn = &lingering_conn.1;
                prev_conn.do_static_hr_refresh_atexit.set(false);
            }

            true
        } else {
            false
        }
    }

    /// Returns true if the disconnect was a success, false if not. An error returns if something else occurs
    pub fn initiate_disconnect(
        &self,
        session_cid: u64,
        ticket: Ticket,
    ) -> Result<bool, NetworkError> {
        let this = inner!(self);
        let res = match this.sessions.sole(session_cid) {
            Some(session) => session.1.initiate_disconnect(ticket),
            None => Ok(false),
        };

        let will_perform_dc = res?;

        if !will_perform_dc {
            // Session not found or already disconnected. Send an API response so
            // the SDK's disconnect_from_server() subscription doesn't hang.
            // NOT gated by DisconnectSignalTracker because:
            // 1. The session is gone from the map — we don't have its kernel_ticket
            // 2. This uses the request `ticket` (not kernel_ticket), routing only
            //    to the specific disconnect caller's callback
            // 3. disconnect_token is None, so downstream token validation rejects
            //    it if a new session has reconnected with the same CID
            this.kernel_tx
                .unbounded_send(NodeResult::Disconnect(Disconnect {
                    ticket,
                    cid_opt: Some(session_cid),
                    success: true,
                    conn_type: Some(ClientConnectionType::Server { session_cid }),
                    message: "Already disconnected".to_string(),
                    disconnect_token: None,
                    reason: Some(CloseReason::Local(ShutdownReason::Shutdown)),
                }))?;
        }

        Ok(will_perform_dc)
    }

    /// Clears a session from the internal map
    pub fn clear_session(&self, key: SessionKey, init_time: Instant) {
        let mut this = inner_mut!(self);
        this.clear_session(key, init_time);
    }

    /// When the registration process completes, and before sending the kernel a message, this should be called on BOTH ends
    /// A managed node's answer to `AbortLink`: ends what the client connect `ticket` started,
    /// whatever stage it reached, before the node reads its next request. Its claim on the
    /// provisional key is given back and its provisional session leaves the map at once, so the
    /// account's next connect is admitted; the session itself stops on its own task. A session
    /// that already connected under `ticket` is stopped too: its requester is gone, and a
    /// session nobody holds would refuse that account's next login.
    pub(crate) fn abort_connect(&self, ticket: Ticket) -> bool {
        let mut this = inner_mut!(self);
        let claims = this.provisional_reservations.len();
        this.provisional_reservations
            .retain(|_, held| *held != ticket);
        let mut aborted = this.provisional_reservations.len() != claims;
        let started_by =
            |sess: &CitadelSession<R, T>| !sess.is_server && sess.kernel_ticket.get() == ticket;
        let provisional = this
            .provisional_connections
            .iter()
            .find(|(_, (_, _, sess))| started_by(sess))
            .map(|(key, _)| key.clone());
        if let Some((_, _, sess)) =
            provisional.and_then(|key| this.provisional_connections.remove(&key))
        {
            sess.shutdown();
            aborted = true;
        }
        if let Some((_, sess)) = this.sessions.values().find(|(_, sess)| started_by(sess)) {
            sess.shutdown();
            aborted = true;
        }
        aborted
    }

    pub fn clear_provisional_session(&self, key: &ProvisionalKey, init_time: Instant) {
        log::trace!(target: "citadel", "Attempting to clear provisional session ...");
        let mut this = inner_mut!(self);
        if let Some((prev_init_time, _, _)) = this.provisional_connections.get(key) {
            if *prev_init_time == init_time {
                this.provisional_connections.remove(key);
            } else {
                log::warn!(target: "citadel", "Attempted to remove a connection {key:?} that was provisional yet for a different process");
            }
        }
    }

    /// Creates a new message group. Returns a key if successful
    pub async fn create_message_group_and_notify(
        &self,
        timestamp: i64,
        ticket: Ticket,
        session_cid: u64,
        peers_to_notify: Vec<u64>,
        security_level: SecurityLevel,
        options: MessageGroupOptions,
    ) -> Option<MessageGroupKey> {
        let peer_layer = { inner!(self).hypernode_peer_layer.clone() };
        let mut options = options;
        if let Some(asked) = options.replay {
            let server = self.server_load().and_then(|load| load.group_log);
            match super::peer::group_replay::admitted_at_creation(&options, asked, server) {
                Ok(limits) => options.replay = Some(limits),
                Err(refusal) => {
                    log::warn!(target: "citadel", "Not creating a group for {session_cid}: {refusal}");
                    return None;
                }
            }
        }

        let key = peer_layer
            .create_new_message_group(session_cid, &peers_to_notify, options)
            .await?;
        let invited = Invited {
            owner: session_cid,
            key,
            invitees: peers_to_notify,
        };
        self.send_invitations(invited, timestamp, ticket, security_level)
            .await;

        // answer every session that asked to be told when this group exists
        for (watcher, watch_ticket) in peer_layer.take_group_watchers(key).await {
            let this = inner!(self);
            if let Err(err) =
                this.send_signal_to_peer_direct(DeviceTarget::AllOf(watcher), |peer_ratchet| {
                    super::packet_crafter::peer_cmd::craft_group_message_packet(
                        peer_ratchet,
                        &GroupBroadcast::GroupAvailable { key },
                        watch_ticket,
                        C2S_IDENTITY_CID,
                        timestamp,
                        security_level,
                    )
                })
            {
                log::warn!(target: "citadel", "Unable to tell watcher {watcher} that {key:?} exists: {err}");
            }
        }

        Some(key)
    }

    /// Returns true if the removal was a success
    pub async fn remove_message_group(
        &self,
        cid_host: u64,
        timestamp: i64,
        ticket: Ticket,
        key: MessageGroupKey,
        security_level: SecurityLevel,
    ) -> bool {
        let peer_layer = { inner!(self).hypernode_peer_layer.clone() };

        if let Some(group) = peer_layer.remove_message_group(key).await {
            {
                let this = inner!(self);
                for peer_cid in group.concurrent_peers.keys() {
                    if *peer_cid != cid_host {
                        if let Err(err) = this.send_signal_to_peer_direct(
                            DeviceTarget::AllOf(*peer_cid),
                            |peer_ratchet| {
                                let signal = GroupBroadcast::Disconnected {
                                    key,
                                    reason: citadel_types::proto::GroupEndReason::ClosedByOwner,
                                };
                                super::packet_crafter::peer_cmd::craft_group_message_packet(
                                    peer_ratchet,
                                    &signal,
                                    ticket,
                                    C2S_IDENTITY_CID,
                                    timestamp,
                                    security_level,
                                )
                            },
                        ) {
                            log::warn!(target: "citadel", "Unable to send d/c signal to peer {peer_cid}: {err}");
                        }
                    }
                }
            }

            // Those invited and not yet answering hear it too: their invitation is gone with it.
            let invitees = group.pending_peers.into_keys().collect();
            let invited = Invited {
                owner: cid_host,
                key,
                invitees,
            };
            self.withdraw_invitations(invited, timestamp, ticket, security_level)
                .await;

            true
        } else {
            false
        }
    }

    /// Removes the supplied peers from the group. Each peer that is successfully removed will receive a group disconnect signal
    /// This will additionally alert each remaining member
    #[allow(clippy::too_many_arguments)]
    pub async fn kick_from_message_group(
        &self,
        mode: GroupMemberAlterMode,
        session_cid: u64,
        timestamp: i64,
        ticket: Ticket,
        key: MessageGroupKey,
        peers: Vec<u64>,
        security_level: SecurityLevel,
    ) -> Result<bool, NetworkError> {
        let peer_layer = { inner!(self).hypernode_peer_layer.clone() };

        let mut to_broadcast_dc = vec![];
        let mut to_broadcast_left = vec![];
        let dc_signal = GroupBroadcast::Disconnected {
            key,
            reason: citadel_types::proto::GroupEndReason::Removed,
        };

        let left_signal = match peer_layer.remove_peers_from_message_group(key, peers).await {
            Ok((peers_removed, peers_remaining)) => {
                log::trace!(target: "citadel", "Peers removed: {:?}", peers_removed);
                if let Some(settled) = peer_layer
                    .commit_gate_members_removed(key, &peers_removed)
                    .await
                {
                    self.notify_commit_settled(settled, ticket, timestamp, security_level);
                }
                // We only notify the members when kicking, not leaving
                if mode == GroupMemberAlterMode::Kick {
                    // notify all the peers removed
                    for peer in &peers_removed {
                        if *peer != session_cid {
                            to_broadcast_dc.push(*peer);
                        }
                    }
                }

                for peer in peers_remaining {
                    if peer != session_cid {
                        to_broadcast_left.push(peer);
                    }
                }

                GroupBroadcast::MemberStateChanged {
                    key,
                    state: MemberState::LeftGroup {
                        cids: peers_removed,
                    },
                }
            }

            Err(_) => {
                log::error!(target: "citadel", "Unable to kick peers from message group");
                return Ok(false);
            }
        };

        // if we get here, dispatch any messages
        let len = to_broadcast_dc.len();
        let peers_and_statuses_dc = to_broadcast_dc
            .into_iter()
            .zip(std::iter::repeat_n(true, len));
        let _ = self
            .send_group_broadcast_signal_to(
                timestamp,
                ticket,
                peers_and_statuses_dc,
                true,
                dc_signal,
                security_level,
            )
            .await
            .map_err(NetworkError::generic)?;

        let len = to_broadcast_left.len();
        let peers_and_statuses_left = to_broadcast_left
            .into_iter()
            .zip(std::iter::repeat_n(true, len));
        let _ = self
            .send_group_broadcast_signal_to(
                timestamp,
                ticket,
                peers_and_statuses_left,
                true,
                left_signal,
                security_level,
            )
            .await
            .map_err(NetworkError::generic)?;

        Ok(true)
    }

    /// Server start-up: loads the persisted group registry before any client can connect, and
    /// tells the members of the groups it does not restore (command hierarchies) that they are gone.
    pub async fn restore_message_groups(&self) -> Result<(), NetworkError> {
        let (peer_layer, time_tracker) = {
            let this = inner!(self);
            (this.hypernode_peer_layer.clone(), this.time_tracker)
        };
        let dissolved = peer_layer.restore_persisted_groups().await?;
        // No session exists yet, so there is no negotiated level to inherit. Standard is what a
        // departing session without security settings falls back to (see the shutdown path).
        let security_level = SecurityLevel::Standard;
        self.notify_groups_dissolved(dissolved, time_tracker.get_global_time_ns(), security_level)
            .await;
        Ok(())
    }

    /// Tells each member of each dissolved group that the group is gone (`Disconnected`), so no
    /// member goes on sending into a group that no longer exists without knowing.
    pub async fn notify_groups_dissolved(
        &self,
        dissolved: Vec<crate::proto::peer::group_retention::DissolvedGroup>,
        timestamp: i64,
        security_level: SecurityLevel,
    ) {
        for (key, members) in dissolved {
            log::info!(target: "citadel", "Group {key:?} dissolved; notifying {} member(s)", members.len());
            let len = members.len();
            if let Err(err) = self
                .send_group_broadcast_signal_to(
                    timestamp,
                    Ticket(0),
                    members.into_iter().zip(std::iter::repeat_n(true, len)),
                    // An offline member is told when it next connects; at a server start every
                    // member is offline, and without the mailbox none of them would ever know.
                    true,
                    GroupBroadcast::Disconnected {
                        key,
                        reason: citadel_types::proto::GroupEndReason::HierarchyOwnerGone,
                    },
                    security_level,
                )
                .await
            {
                log::error!(target: "citadel", "Unable to tell the members of dissolved group {key:?}: {err}");
            }
        }
    }

    /// Broadcasts a message to a target group. A member offline now is mailed it, so it still
    /// receives it later, unless the group is ephemeral: then only members online now receive it.
    pub async fn broadcast_signal_to_group(
        &self,
        session_cid: u64,
        timestamp: i64,
        ticket: Ticket,
        key: MessageGroupKey,
        signal: GroupBroadcast,
        security_level: SecurityLevel,
    ) -> Result<bool, String> {
        let peer_layer = { inner!(self).hypernode_peer_layer.clone() };
        let targets = peer_layer.group_broadcast_targets(key).await;
        self.broadcast_signal_to_targets(
            session_cid,
            timestamp,
            ticket,
            targets,
            signal,
            security_level,
        )
        .await
    }

    /// Sends `signal` to every target but its sender, `session_cid`. `Ok(false)` without
    /// targets, or when a target could be neither reached nor mailed.
    pub async fn broadcast_signal_to_targets(
        &self,
        session_cid: u64,
        timestamp: i64,
        ticket: Ticket,
        targets: Option<GroupBroadcastTargets>,
        signal: GroupBroadcast,
        security_level: SecurityLevel,
    ) -> Result<bool, String> {
        let Some(targets) = targets else {
            return Ok(false);
        };
        let broadcastees = targets
            .members
            .iter()
            .filter(|peer| **peer != session_cid)
            .map(|r| (*r, true));
        log::trace!(target: "citadel", "[Server/Group] peers_and_statuses: {broadcastees:?}");
        let (_success, failed) = self
            .send_group_broadcast_signal_to(
                timestamp,
                ticket,
                broadcastees,
                targets.mail_if_offline,
                signal,
                security_level,
            )
            .await?;
        Ok(failed.is_empty())
    }

    /// sends a signal to the peer using the correct PQC and Drill cryptosystem
    /// NOTE: THIS WILL PANIC if `target_cid` == the implicated cid from the closure that calls this
    /// Sends `signal` to each session `target` names; true if at least one took it.
    pub fn send_signal_to_peer(
        &self,
        target: DeviceTarget,
        ticket: Ticket,
        signal: PeerSignal,
        timestamp: i64,
        security_level: SecurityLevel,
    ) -> bool {
        self.send_signal_to_sessions_since(target, None, ticket, signal, timestamp, security_level)
    }

    /// [`Self::send_signal_to_peer`], to only the sessions whose node announced `since` or later
    /// when given: what an older node cannot read is not sent to it.
    pub(crate) fn send_signal_to_sessions_since(
        &self,
        target: DeviceTarget,
        since: Option<(u8, u8, u8)>,
        ticket: Ticket,
        signal: PeerSignal,
        timestamp: i64,
        security_level: SecurityLevel,
    ) -> bool {
        let this = inner!(self);
        let mut sent = false;
        for (_, (_, sess)) in this.sessions.targets(target) {
            if let Some(since) = since {
                let theirs = inner_state!(sess.state_container).adjacent_protocol_version;
                if !crate::constants::protocol_version_at_least(theirs, since) {
                    continue;
                }
            }
            if let Some(to_primary_stream) = sess.to_primary_stream.as_ref() {
                let accessor = EndpointCryptoAccessor::C2S(sess.state_container.clone());
                sent |= accessor
                    .borrow_hr(None, |hr, _| {
                        let packet = super::packet_crafter::peer_cmd::craft_peer_signal(
                            hr,
                            signal.clone(),
                            ticket,
                            timestamp,
                            security_level,
                        )
                        .map_err(|err| err.into_string())?;
                        to_primary_stream
                            .send_sealable(packet)
                            .map_err(|err| err.to_string())
                    })
                    .map(|r| r.is_ok())
                    .unwrap_or(false);
            }
        }
        sent
    }

    /// Ensures the mailbox and tracked event queue are loaded into the [PeerLayer]
    pub async fn register_session_with_peer_layer(
        &self,
        session_cid: u64,
    ) -> Result<Option<crate::proto::peer::mailbox::TakenMail>, NetworkError> {
        let peer_layer = { inner!(self).hypernode_peer_layer.clone() };

        peer_layer.register_peer(session_cid).await
    }

    /// Removes a virtual connection `session_cid` from `peer`, the session at the other end of
    /// its route.
    pub fn disconnect_virtual_conn(
        &self,
        session_cid: u64,
        peer: SessionKey,
        on_internal_disconnect: impl FnOnce(&R) -> Result<Sealable, NetworkError>,
    ) -> Result<(), String> {
        if session_cid == peer.cid {
            return Err("Implicated CID cannot equal peer cid".to_string());
        }

        let this = inner!(self);
        if let Some(peer_sess) = this.sessions.get(&peer) {
            let sess = &peer_sess.1;
            let to_primary = sess.to_primary_stream.as_ref().unwrap();

            let accessor = EndpointCryptoAccessor::C2S(sess.state_container.clone());
            accessor
                .borrow_hr(None, |hr, state_container| {
                    state_container.remove_udp_channel(session_cid);
                    // Mark vconn inactive but do NOT remove from HashMap.
                    // Removal races with concurrent packet processing that
                    // needs the vconn's ratchet for decryption.
                    if let Some(vconn) =
                        state_container.active_virtual_connections.get(&session_cid)
                    {
                        vconn.is_active.store(false, Ordering::SeqCst);
                        let packet = on_internal_disconnect(hr).map_err(|err| err.into_string())?;
                        to_primary
                            .send_sealable(packet)
                            .map_err(|err| err.to_string())
                    } else {
                        Ok(())
                    }
                })
                .map_err(|err| err.into_string())?
        } else {
            Ok(())
        }
    }

    /// Sends `packet`, sealed for each, to every session `target` names. Fails when none is
    /// live, or when any send fails.
    pub fn route_packet_to(
        &self,
        target: DeviceTarget,
        packet: impl Fn(&R) -> Result<Sealable, NetworkError>,
    ) -> Result<(), String> {
        let lock = inner!(self);
        let sessions = lock.sessions.targets(target);
        if sessions.is_empty() {
            return Err(format!("Target {target:?} does not exist (route err)"));
        }
        for (key, (_, sess_ref)) in sessions {
            let peer_sender = sess_ref.to_primary_stream.as_ref().unwrap();
            let accessor = EndpointCryptoAccessor::C2S(sess_ref.state_container.clone());
            accessor.borrow_hr(None, |hr, _| {
                log::trace!(target: "citadel", "Routing packet through primary stream -> {key:?}");
                let packet = packet(hr).map_err(|err| err.into_string())?;
                peer_sender.send_sealable(packet).map_err(|err| err.to_string())
            }).map_err(|err| err.into_string())??;
        }
        Ok(())
    }

    /// Stores the `signal` inside the internal timed-queue for `session_cid`, and then sends `packet` to `target_cid`.
    /// After `timeout`, the closure `on_timeout` is executed.
    ///
    /// `target_registration` is the backend's answer to "is `target_cid` registered here?". The
    /// caller resolves it before taking the peer-layer lock it passes in, so that lock is never
    /// held across the backend round-trip.
    #[allow(clippy::too_many_arguments)]
    pub async fn route_signal_primary(
        &self,
        peer_layer: &mut CitadelNodePeerLayerInner<R>,
        target_registration: Result<bool, String>,
        origin: SessionKey,
        target_cid: u64,
        ticket: Ticket,
        signal: PeerSignal,
        packet: impl Fn(&R) -> Result<Sealable, NetworkError>,
        timeout: Duration,
        crossing: Crossing,
        on_timeout: impl Fn(PeerSignal) + SyncContextRequirements,
    ) -> Result<(), String> {
        let session_cid = origin.cid;
        if session_cid == target_cid {
            return Err("Target CID cannot be equal to the implicated CID".to_string());
        }
        peer_layer
            .admit_posting(session_cid)
            .map_err(|err| err.into_string())?;

        // A request rings every signed-in device of the target: the first answer is the
        // account's, and goes back to `origin` alone (`route_signal_response_primary`).
        let (account_manager, peer_sessions) = {
            let this = inner!(self);
            (
                this.account_manager.clone(),
                this.sessions
                    .of_cid(target_cid)
                    .map(|(_, r)| r.1.clone())
                    .collect::<Vec<_>>(),
            )
        };

        if target_registration? {
            let pers = account_manager.get_persistence_handler().clone();

            if !peer_sessions.is_empty() {
                peer_layer
                    .insert_tracked_posting(origin, timeout, ticket, signal, crossing, on_timeout)
                    .await;
                for sess_ref in &peer_sessions {
                    let peer_sender = sess_ref.to_primary_stream.as_ref().unwrap();
                    let accessor = EndpointCryptoAccessor::C2S(sess_ref.state_container.clone());
                    accessor.borrow_hr(None, |hr, _| {
                        log::trace!(target: "citadel", "Routing packet through primary stream ({session_cid} -> {target_cid})");
                        let packet = packet(hr).map_err(|err| err.into_string())?;
                        peer_sender.send_sealable(packet).map_err(|err| err.to_string())
                    }).map_err(|err| err.into_string())??;
                }
                Ok(())
            } else {
                // The target is registered but offline. The signal is held for its next connect
                // only if `mailbox` allows it; the return ticket is tracked only once it is held.
                crate::proto::peer::mailbox::mail_from(
                    &pers,
                    target_cid,
                    session_cid,
                    signal.clone(),
                )
                .await
                .map_err(|err| err.into_string())?;
                peer_layer
                    .insert_tracked_posting(origin, timeout, ticket, signal, crossing, on_timeout)
                    .await;
                Ok(())
            }
        } else {
            Err(format!("CID {target_cid} is not registered locally"))
        }
    }

    /// Stops every registered session, then waits, within the drain deadline, for each to send
    /// what it had accepted (`link::drain`). Released or not, they are past their last send.
    pub(crate) async fn stop_and_drain(&self) {
        let drains: Vec<_> = inner!(self)
            .sessions
            .values()
            .map(|(stopper, session)| {
                let _ = stopper.send(());
                session.outbound_drain.clone()
            })
            .collect();
        futures::future::join_all(drains.iter().map(|drain| drain.settled())).await;
    }

    /// Stops every registered session and waits until each has been released. Sessions that
    /// ended before this call are not waited on: they are no longer in the map.
    pub(crate) async fn shutdown(self) -> Result<(), NetworkError> {
        let (ledger, stopping) = {
            let inner = inner!(self);
            let stopping = inner
                .sessions
                .values()
                .map(|(stopper, session)| {
                    let _ = stopper.send(());
                    session.alive_tracker()
                })
                .collect::<Vec<_>>();
            (inner.ledger.clone(), stopping)
        };

        ledger
            .released_when(|| stopping.iter().any(|session| session.is_held()))
            .await;
        log::trace!(target: "citadel", "All sessions dropped");
        Ok(())
    }

    /// Where the node's remote reads its [`SessionFootprint`](crate::proto::session_ledger::SessionFootprint).
    pub(crate) fn footprint_source(&self) -> crate::proto::session_ledger::FootprintSource {
        let inner = inner!(self);
        crate::proto::session_ledger::FootprintSource {
            ledger: inner.ledger.clone(),
            disconnect_tracker: inner.disconnect_tracker.clone(),
        }
    }

    /// Sends a [GroupBroadcast] message to `peer_cid`. Ensures the target is mutual before sending
    /// `mail_if_offline`: Deposits mail if the target is offline
    /// NOTE: it is the duty of the calling closure to ensure that the [MessageGroup] exists!
    /// NOTE: This does not check to see if the two peers can send to each other. That is up to the caller to ensure that
    pub async fn send_group_broadcast_signal_to(
        &self,
        timestamp: i64,
        ticket: Ticket,
        peers_and_statuses: impl Iterator<Item = (u64, bool)>,
        mail_if_offline: bool,
        signal: GroupBroadcast,
        security_level: SecurityLevel,
    ) -> Result<(Vec<u64>, Vec<u64>), String> {
        let delivery = self
            .deliver_group_broadcast_signal_to(
                timestamp,
                ticket,
                peers_and_statuses,
                mail_if_offline,
                signal,
                security_level,
            )
            .await?;
        let mut peers_okay = delivery.direct;
        peers_okay.extend(delivery.mailed);
        Ok((peers_okay, delivery.failed))
    }

    /// As [`Self::send_group_broadcast_signal_to`], telling apart the peers the signal reached
    /// directly from those it was mailed to. A group's messages and Commits are positioned in
    /// the group's order first (see `group_position`).
    pub async fn deliver_group_broadcast_signal_to(
        &self,
        timestamp: i64,
        ticket: Ticket,
        peers_and_statuses: impl Iterator<Item = (u64, bool)>,
        mail_if_offline: bool,
        signal: GroupBroadcast,
        security_level: SecurityLevel,
    ) -> Result<GroupFanOut, String> {
        let event = super::peer::group_position::positioned_event(&signal);
        let Some(key) = super::peer::group_position::positioned_group(&signal).or(event) else {
            return self
                .deliver_positioned(
                    None,
                    timestamp,
                    ticket,
                    peers_and_statuses,
                    mail_if_offline,
                    signal,
                    security_level,
                )
                .await;
        };
        let peer_layer = { inner!(self).hypernode_peer_layer.clone() };
        let mut book = peer_layer.group_order.lock(key).await;
        let now_ns = { inner!(self).time_tracker.get_global_time_ns() };
        // A change of members or owner takes a position only in a group that keeps a log.
        if event.is_some()
            && !peer_layer
                .group_keeps_log(&mut book, key)
                .await
                .map_err(|err| err.into_string())?
        {
            return self
                .deliver_positioned(
                    None,
                    timestamp,
                    ticket,
                    peers_and_statuses,
                    mail_if_offline,
                    signal,
                    security_level,
                )
                .await;
        }
        let positioned = peer_layer
            .position_group_broadcast(&mut book, key, signal, now_ns)
            .await
            .map_err(|err| err.into_string())?;
        match positioned {
            super::peer::group_position::Positioned::New { frame, position } => {
                self.deliver_positioned(
                    Some((key, position)),
                    timestamp,
                    ticket,
                    peers_and_statuses,
                    mail_if_offline,
                    frame,
                    security_level,
                )
                .await
            }
            // Only a message has an id to be retried under, and messages are relayed by
            // `group_message_relay`, which answers a retry itself.
            super::peer::group_position::Positioned::Retry { position } => Err(format!(
                "{key:?}: a broadcast here was positioned already, at {}",
                position.seq
            )),
        }
    }

    /// Fans `signal` out. For a group's own traffic, `positioned` is its group and position, and
    /// the caller holds the group order lock (`CitadelNodePeerLayer::group_order`) until this
    /// returns, which orders the fan-out against every other one and against a member's replay
    /// (`group_resume`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn deliver_positioned(
        &self,
        positioned: Option<(MessageGroupKey, GroupPosition)>,
        timestamp: i64,
        ticket: Ticket,
        peers_and_statuses: impl Iterator<Item = (u64, bool)>,
        mail_if_offline: bool,
        signal: GroupBroadcast,
        security_level: SecurityLevel,
    ) -> Result<GroupFanOut, String> {
        let mut peers_failed = Vec::new();
        let mut peers_okay = Vec::new();
        let mut to_mail = Vec::new();
        let mut offline = Vec::new();
        // A group's own traffic goes live only to members back in the group; it is held for the
        // rest.
        let backlogged = positioned.map(|(key, _)| key);
        let peer_layer = { inner!(self).hypernode_peer_layer.clone() };
        let resumed = match backlogged {
            Some(key) => Some(peer_layer.resumed_members(key).await),
            None => None,
        };

        // Serialized once; sealed for each member.
        let serialized = citadel_user::serialization::SyncIO::serialize_to_vector(&signal)
            .map_err(|err| err.into_string())?;
        let pers = {
            let this = inner!(self);
            for (peer, is_registered) in peers_and_statuses {
                #[cfg(feature = "localhost-testing")]
                if crate::test_hooks::skips_group_frame(peer, &signal) {
                    peers_okay.push(peer);
                    continue;
                }
                let away = resumed.as_ref().is_some_and(|back| !back.contains(&peer));
                if is_registered {
                    if away || this
                        .send_signal_to_peer_direct(DeviceTarget::AllOf(peer), |peer_ratchet| {
                            super::packet_crafter::peer_cmd::craft_serialized_group_message_packet(
                                peer_ratchet,
                                &serialized,
                                ticket,
                                C2S_IDENTITY_CID,
                                timestamp,
                                security_level,
                            )
                        })
                        .is_err()
                    {
                        // on error, try adding to mailbox
                        if mail_if_offline {
                            to_mail.push(peer);
                        } else {
                            offline.push(peer);
                        }
                    } else {
                        // okay
                        peers_okay.push(peer);
                    }
                } else {
                    peers_failed.push(peer);
                }
            }

            (
                this.account_manager.get_persistence_handler().clone(),
                this.server_load.as_ref().map(|load| load.group_mail),
                this.time_tracker.get_global_time_ns(),
            )
        };
        let (pers, group_mail, now_ns) = pers;

        // A group's own traffic waits in the member's backlog for that group, bounded and replayed
        // in order once the member is back in the group; anything else waits in its mailbox.
        let mut mailed = Vec::with_capacity(to_mail.len());
        let mut backlog_full = Vec::new();
        for peer in to_mail {
            // A replay group's log holds it for every member that is away.
            if positioned.is_some_and(|(_, position)| position.chain.is_some()) {
                mailed.push(peer);
                continue;
            }
            if let Some((key, position)) = positioned {
                let limits = group_mail.ok_or("only a server holds group mail")?;
                let max_age = limits.max_age_for(peer_layer.group_retention(key).await);
                let holding = super::peer::group_mail::hold(
                    &pers,
                    peer,
                    key,
                    position.seq,
                    &signal,
                    &limits,
                    max_age,
                    now_ns,
                )
                .await
                .map_err(|err| err.into_string())?;
                match holding {
                    super::peer::group_mail::Holding::Held => mailed.push(peer),
                    super::peer::group_mail::Holding::BacklogFull => backlog_full.push(peer),
                }
            } else {
                CitadelNodePeerLayer::try_add_mailbox(
                    &pers,
                    peer,
                    PeerSignal::BroadcastConnected {
                        session_cid: peer,
                        group_broadcast: signal.clone(),
                    },
                )
                .await
                .map_err(|err| err.into_string())?;
                mailed.push(peer);
            }
        }

        Ok(GroupFanOut {
            direct: peers_okay,
            mailed,
            offline,
            backlog_full,
            failed: peers_failed,
        })
    }

    /// The cids among `cids` with a session here.
    pub fn connected(&self, cids: &[u64]) -> HashSet<u64> {
        let this = inner!(self);
        cids.iter()
            .copied()
            .filter(|cid| this.sessions.contains_cid(*cid))
            .collect()
    }

    /// Tells `settled.owner`, the owner that made it, that its Commit for `settled.epoch` has settled.
    pub fn notify_commit_settled(
        &self,
        settled: Settled,
        ticket: Ticket,
        timestamp: i64,
        security_level: SecurityLevel,
    ) {
        let Settled { key, epoch, owner } = settled;
        let signal = GroupBroadcast::CommitSettled { key, epoch };
        if let Err(err) = self.route_packet_to(DeviceTarget::AllOf(owner), |ratchet| {
            super::packet_crafter::peer_cmd::craft_group_message_packet(
                ratchet,
                &signal,
                ticket,
                C2S_IDENTITY_CID,
                timestamp,
                security_level,
            )
        }) {
            log::warn!(target: "citadel", "Commit for {key:?} epoch {epoch} settled, but its owner could not be told: {err}");
        }
    }

    /// NOTE: The order flips in the response.
    /// Further, the PeerResponse changes state: it becomes Some() instead of None upon reply
    /// Returns the target_cid's Session to handle updates on the internal state as necessary
    /// Also returns the [TrackedPosting] that was posted when the signal initially crossed through
    /// the HyperLAN Server
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub async fn route_signal_response_primary(
        &self,
        session_cid: u64,
        target_cid: u64,
        ticket: Ticket,
        answer: Answer,
        session: &CitadelSession<R, T>,
        packet: impl FnOnce(&R) -> Result<Sealable, NetworkError>,
        post_send: impl FnOnce(
            &CitadelSession<R, T>,
            PeerSignal,
        ) -> Result<PrimaryProcessorResult, NetworkError>,
    ) -> Result<Result<PrimaryProcessorResult, NetworkError>, String> {
        // Instead of checking for registration, check the `session_cid`'s timed queue for a ticket corresponding to Ticket.
        let tracked_posting = {
            session
                .hypernode_peer_layer
                .inner
                .write()
                .await
                .remove_answered_posting(target_cid, ticket, session_cid, answer)
        };
        if let Some((tracked_posting, origin)) = tracked_posting {
            // The answer goes to the device whose session posted the request.
            let this = inner!(self);
            if let Some(target_sess) = this.sessions.get(&SessionKey::new(target_cid, origin)) {
                //let ret = target_sess.clone();

                let sess_ref = &target_sess.1;
                let peer_sender = sess_ref.to_primary_stream.as_ref().unwrap();
                let accessor = EndpointCryptoAccessor::C2S(sess_ref.state_container.clone());

                let packet = accessor
                    .borrow_hr(None, |hr, _| packet(hr))
                    .and_then(|packet| packet)
                    .map_err(|err| err.into_string())?;
                // Recorded first: the peer may act on the answer before this thread runs again.
                peer_sender
                    .send_once_settled(packet, || (post_send)(sess_ref, tracked_posting))
                    .map_err(|err| err.to_string())
            } else {
                // session no longer exists. Could have been that the `session_cid` responded too late. Send an error back, saying it expired
                Err(format!(
                    "Session for {target_cid} is not active, and thus no room for consent"
                ))
            }
        } else {
            // the tracked posting doesn't exist. It may have expired. In either case, the potential session is invalid
            Err(format!(
                "Tracked posting {ticket} for {target_cid} -> {session_cid} does not exist"
            ))
        }
    }
}

/// Where a group signal went: to a connected session, to the mailbox of a registered peer that
/// had none, to nobody because the peer is offline and nothing is mailed, or nowhere (not
/// registered with the sender).
#[derive(Default, Debug)]
pub struct GroupFanOut {
    pub direct: Vec<u64>,
    pub mailed: Vec<u64>,
    pub offline: Vec<u64>,
    /// Members whose backlog for the group is at its cap: the signal was not held for them.
    pub backlog_full: Vec<u64>,
    pub failed: Vec<u64>,
}

impl<R: Ratchet, T: PlatformOps> HdpSessionManagerInner<R, T> {
    /// Marks `peer_cid`'s route back to `session_cid` ended, as the refusal relayed from
    /// `session_cid` ended its own route to `peer_cid` (`relay_route::end_refused_route`).
    pub(crate) fn end_route_back(&self, session_cid: u64, peer: SessionKey) {
        if let Some(peer_sess) = self.sessions.get(&peer) {
            let state_container = inner_state!(peer_sess.1.state_container);
            if let Some(route) = state_container.active_virtual_connections.get(&session_cid) {
                route.is_active.store(false, Ordering::SeqCst);
            }
        }
    }

    /// Clears a session from the SessionManager
    /// Stops every session this node holds for `cid` (admitted or still provisional) and forgets
    /// it, freeing the CID for a new connection. STOP it, do not merely forget it: removing the
    /// map entry alone left the session's task running, a zombie that still holds peer vconns and
    /// whose own teardown fires later, by which time the replacement session owns that CID -- and
    /// that teardown is keyed only by CID. Returns the admitted session, if there was one.
    pub(crate) fn stop_and_forget(
        &mut self,
        target: AdmissionTarget,
    ) -> Option<CitadelSession<R, T>> {
        let keys: Vec<SessionKey> = match target {
            AdmissionTarget::Device(key) => vec![key],
            AdmissionTarget::Account(cid) => self.sessions.of_cid(cid).map(|(k, _)| k).collect(),
        };
        let mut admitted = None;
        for key in keys {
            if let Some((stopper, session)) = self.sessions.remove(&key) {
                self.remember_ended(key, &session);
                // Err means nothing is subscribed, i.e. it has already shut down. That is the
                // good outcome, not a failure.
                if stopper.send(()).is_err() {
                    citadel_logging::trace!(target: "citadel", "Stopped session {key:?} had already ended");
                }
                admitted = Some(session);
            }
        }
        self.provisional_connections
            .retain(|_, (_, stopper, sess)| {
                let ours = target.covers(sess.session_cid.get(), sess.device.get());
                if ours {
                    let _ = stopper.send(());
                }
                !ours
            });
        self.provisional_cid_reservations
            .retain(|key, _| !target.covers(Some(key.cid), Some(key.device)));
        admitted
    }

    /// Server side: keeps an ended session's resume token for the admission policy's grace,
    /// so its client's reconnect is not asked the check again (see `EndedSessions`), and
    /// records the end in the backend's durable copy (see `session_resume_store`).
    fn remember_ended(&mut self, key: SessionKey, session: &CitadelSession<R, T>) {
        let cid = key.cid;
        if !session.is_server {
            return;
        }
        let Some(issued) = session.resume.get().issued() else {
            return;
        };
        let Some(policy) = self.account_manager.get_misc_settings().admission.clone() else {
            return;
        };
        self.ended_sessions
            .on_session_end(key, issued, Instant::now(), policy.resume_grace());
        let pers = self.account_manager.get_persistence_handler().clone();
        // The end is now, not whenever the write below gets to run.
        let ended_ms = session_resume_store::now_ms();
        spawn!(async move {
            let stored = match ended_ms {
                Ok(ended_ms) => session_resume_store::on_ended(&pers, cid, &issued, ended_ms).await,
                Err(err) => Err(err),
            };
            if let Err(err) = stored {
                log::error!(target: "citadel", "Unable to record the end of {cid}'s session: after a restart its reconnect counts only within the grace of the node's start: {err}");
            }
        });
    }

    pub fn clear_session(&mut self, key: SessionKey, init_time: Instant) {
        if let Some((_, session)) = self.sessions.get(&key) {
            if session.init_time == init_time {
                if let Some((_, session)) = self.sessions.remove(&key) {
                    self.remember_ended(key, &session);
                }
                log::info!(target: "citadel", "Session for {key:?} cleared");
            } else {
                log::warn!(target: "citadel", "Attempted to remove a connection {key:?} that was for a different process");
            }
        }
    }

    // for use by the server. This skips the whole ticket-tracking processes intermediate to the routing above
    pub fn send_signal_to_peer_direct(
        &self,
        target: DeviceTarget,
        packet: impl Fn(&R) -> Result<Sealable, NetworkError>,
    ) -> Result<(), NetworkError> {
        let sessions = self.sessions.targets(target);
        if sessions.is_empty() {
            return Err(error!(
                ErrorCode::SessionManagerPeerSessionNotFound,
                target.cid()
            ));
        }
        for (_, (_, peer_sess)) in sessions {
            let peer_sender = peer_sess
                .to_primary_stream
                .as_ref()
                .ok_or_else(|| error!(ErrorCode::SessionManagerPeerStreamAbsent))?;
            let accessor = EndpointCryptoAccessor::C2S(peer_sess.state_container.clone());
            accessor.borrow_hr(None, |hr, _| {
                let packet = packet(hr)?;
                peer_sender
                    .send_sealable(packet)
                    .map_err(|err| NetworkError::msg(err.to_string()))
            })??;
        }
        Ok(())
    }
}
