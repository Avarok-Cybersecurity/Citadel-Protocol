//! # Citadel Protocol Session Management
//!
//! This module implements the core session management functionality for the Citadel Protocol.
//! A session represents an active connection between two peers and handles all aspects of
//! communication, including encryption, packet processing, and state management.
//!
//! ## Session Lifecycle
//!
//! 1. **Initialization**: A session is created with [`CitadelSession::new`]
//! 2. **Authentication**: The session performs initial authentication and key exchange
//! 3. **Active State**: Handles packet processing and maintains connection state
//! 4. **Termination**: Clean shutdown with proper resource cleanup
//!
//! ## Features
//!
//! - **State Management**: Tracks session state transitions and handles reconnection
//! - **Packet Processing**: Efficient handling of protocol packets
//! - **File Transfer**: Secure file transfer with configurable security levels
//! - **UDP Support**: Optional UDP connectivity for performance-critical operations
//! - **Clean Shutdown**: Proper resource cleanup and connection termination
//! - **Security**: Post-quantum cryptographic primitives for all session data
//! - **Perfect Forward Secrecy**: Maintained through the stacked ratchet protocol
//! - **Session Key Rotation**: Automatic rotation based on configurable parameters
//! - **Memory Security**: Sensitive data is securely zeroed when dropped
//!
//! ## Security Considerations
//!
//! - All session data is encrypted using post-quantum cryptographic primitives
//! - Perfect forward secrecy is maintained through the stacked ratchet protocol
//! - Session keys are automatically rotated based on configurable parameters
//! - Memory containing sensitive data is securely zeroed when dropped

use crate::proto::traffic::meter::{C2sMeter, StreamMeter};
use std::sync::atomic::Ordering;
//use async_std::prelude::*;
use crate::proto::misc::platform_ops::PlatformOps;
use crate::proto::packet_processor::includes::Instant;
use bytes::BytesMut;
use futures::{FutureExt, StreamExt, TryFutureExt, TryStreamExt};

use citadel_crypt::ratchets::Ratchet;
use citadel_types::proto::{ClientConnectionType, UdpMode};
use citadel_user::account_manager::AccountManager;
use citadel_user::auth::proposed_credentials::ProposedCredentials;
use citadel_user::client_account::ClientNetworkAccount;
use citadel_wire::hypernode_type::NodeType;
use netbeam::time_tracker::TimeTracker;

use crate::auth::AuthenticationRequest;
use crate::constants::{
    FIREWALL_KEEP_ALIVE_UDP, HDP_HEADER_BYTE_LEN, INITIAL_RECONNECT_LOCKOUT_TIME_NS,
    KEEP_ALIVE_INTERVAL_MS, KEEP_ALIVE_TIMEOUT_NS, LOGIN_EXPIRATION_TIME,
    REKEY_UPDATE_FREQUENCY_STANDARD,
};
use crate::error::NetworkError;
use crate::prelude::{GroupBroadcast, PeerEvent, PeerResponse};
use crate::proto::endpoint_crypto_accessor::EndpointCryptoAccessor;
use citadel_io::{error, Dbg, ErrorCode};
//use futures_codec::Framed;
use crate::proto::misc;
use crate::proto::misc::dual_cell::DualCell;
use crate::proto::misc::dual_late_init::DualLateInit;
use crate::proto::misc::dual_rwlock::DualRwLock;
use crate::proto::session_resume::HeldSessionResume;
//use futures_codec::Framed;
use crate::proto::disconnect_tracker::{DisconnectSignalTracker, DisconnectToken};
use crate::proto::node_result::{ConnectFail, Disconnect, InternalServerError, NodeResult};
use crate::proto::outbound_budget::MAX_QUEUED_OUTBOUND_BYTES;
use crate::proto::outbound_sender::budgeted_primary_channel;
use crate::proto::outbound_sender::{channel, unbounded, SendError, UnboundedSender};
use crate::proto::outbound_sender::{OutboundPrimaryStreamReceiver, OutboundPrimaryStreamSender};
use crate::proto::packet::{packet_flags, HdpPacket, HeaderObfuscator};
use crate::proto::packet_crafter::peer_cmd::C2S_IDENTITY_CID;
use crate::proto::packet_crafter::{self, ObjectTransmitter};
use crate::proto::packet_processor::disconnect_packet::SUCCESS_DISCONNECT;
use crate::proto::packet_processor::includes::{Duration, SocketAddr};
use crate::proto::packet_processor::raw_primary_packet::{check_proxy, ReceivePortType};
use crate::proto::packet_processor::{self, PrimaryProcessorResult};
use crate::proto::peer::negotiation::displaced_accept;
use crate::proto::peer::p2p_conn_handler::P2PInboundHandle;
use crate::proto::peer::peer_layer::{CitadelNodePeerLayer, PeerSignal};
use crate::proto::remote::{NodeRemote, Ticket};
use crate::proto::session_manager::CitadelSessionManager;
use crate::proto::session_queue_handler::{
    QueueWorkerResult, QueueWorkerTicket, SessionQueueWorker, SessionQueueWorkerHandle,
    DRILL_REKEY_WORKER, FIREWALL_KEEP_ALIVE, KEEP_ALIVE_CHECKER, PROVISIONAL_CHECKER,
    RESERVED_CID_IDX,
};
use crate::proto::state_container::{
    FileKey, GroupKey, OutboundFileTransfer, OutboundTransmitterContainer, StateContainer,
    StateContainerInner, VirtualConnectionType, VirtualTargetType,
};
use crate::proto::state_subcontainers::preconnect_state_container::UdpChannelSender;
use crate::proto::state_subcontainers::rekey_container::calculate_update_frequency;
use crate::proto::transfer_stats::TransferStats;
use bytemuck::NoUninit;
use citadel_crypt::endpoint_crypto_container::EndpointRatchetConstructor;
use citadel_crypt::messaging::MessengerLayerOrderedMessage;
use citadel_crypt::prelude::ConstructorOpts;
use citadel_crypt::ratchets::ratchet_manager::RatchetMessage;
use citadel_crypt::scramble::streaming_crypt_scrambler::{scramble_encrypt_source, ObjectSource};
use citadel_io::time::{SystemTime, UNIX_EPOCH};
use citadel_types::crypto::{HeaderObfuscatorSettings, PreSharedKey, SecBuffer, SecurityLevel};
use citadel_types::proto::timing::FILE_GROUP_CHECK_PERIOD;
use citadel_types::proto::ConnectMode;
use citadel_types::proto::SessionSecuritySettings;
use citadel_types::proto::TransferType;
use citadel_types::proto::VirtualObjectMetadata;
use citadel_user::backend::PersistenceHandler;
use citadel_user::prelude::ConnectProtocol;
use citadel_wire::exports::Connection;
use citadel_wire::nat_identification::NatType;
use serde::{Deserialize, Serialize};
use std::ops::Deref;
use std::path::PathBuf;
use zerocopy::AsBytes;
//use crate::define_struct;

// Defines the primary structure which wraps the inner device
//define_outer_struct_wrapper!(HdpSession, HdpSessionInner);

/// Allows a connection stream to be worked on by a single worker
#[derive(Clone)]
pub struct CitadelSession<R: Ratchet, T: PlatformOps> {
    #[cfg(not(feature = "multi-threaded"))]
    pub inner: std::rc::Rc<CitadelSessionInner<R, T>>,
    #[cfg(feature = "multi-threaded")]
    pub inner: std::sync::Arc<CitadelSessionInner<R, T>>,
}

enum SessionShutdownReason {
    ProperShutdown,
    Error(NetworkError),
}

/// The bound on a session's final reply reaching the socket before the session ends (S-C5): the
/// flush barrier behind an `EndSessionAndReplyToSender` reply and behind the disconnect
/// responder's FINAL. The barrier is acknowledged as soon as the writer has flushed, so this is
/// paid in full only when the peer has stopped reading and the write can never finish.
pub(crate) const FINAL_REPLY_FLUSH_GRACE: std::time::Duration =
    std::time::Duration::from_millis(250);

/// How long handlers already running may finish once the inbound stream has ended. They
/// were answering a peer that has gone; the grace only lets a final packet's processing
/// (a disconnect, a last request) complete rather than being cut mid-way.
const STREAM_END_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

/// Which half of a session's future ended it.
///
/// `Deliberate` is this node calling `shutdown()` — a completed registration, a
/// requested disconnect. `Stream` is the socket ending: EOF or a writer error.
/// The distinction only matters for a session that is still provisional, where
/// the two are otherwise indistinguishable `Ok(())`s with opposite meanings.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum SessionEnd {
    Deliberate,
    Stream,
}

impl<R: Ratchet, T: PlatformOps> CitadelSession<R, T> {
    /// This session's key in the session map, once it is admitted.
    pub(crate) fn session_key(&self) -> Option<crate::proto::session_map::SessionKey> {
        let cid = self.session_cid.get()?;
        let device = self.device.get()?;
        Some(crate::proto::session_map::SessionKey::new(cid, device))
    }

    pub fn strong_count(&self) -> usize {
        #[cfg(not(feature = "multi-threaded"))]
        {
            std::rc::Rc::strong_count(&self.inner)
        }

        #[cfg(feature = "multi-threaded")]
        {
            std::sync::Arc::strong_count(&self.inner)
        }
    }

    #[cfg(not(feature = "multi-threaded"))]
    pub fn as_weak(&self) -> std::rc::Weak<CitadelSessionInner<R, T>> {
        std::rc::Rc::downgrade(&self.inner)
    }

    #[cfg(feature = "multi-threaded")]
    pub fn as_weak(&self) -> std::sync::Weak<CitadelSessionInner<R, T>> {
        std::sync::Arc::downgrade(&self.inner)
    }

    #[cfg(feature = "multi-threaded")]
    pub fn upgrade_weak(this: &std::sync::Weak<CitadelSessionInner<R, T>>) -> Option<Self> {
        this.upgrade().map(|inner| Self { inner })
    }

    #[cfg(not(feature = "multi-threaded"))]
    pub fn upgrade_weak(this: &std::rc::Weak<CitadelSessionInner<R, T>>) -> Option<Self> {
        this.upgrade().map(|inner| Self { inner })
    }

    pub(crate) fn alive_tracker(&self) -> SessionAliveTracker<R, T> {
        SessionAliveTracker {
            weak: self.as_weak(),
        }
    }
}

pub(crate) struct SessionAliveTracker<R: Ratchet, T: PlatformOps> {
    #[cfg(not(feature = "multi-threaded"))]
    weak: std::rc::Weak<CitadelSessionInner<R, T>>,
    #[cfg(feature = "multi-threaded")]
    weak: std::sync::Weak<CitadelSessionInner<R, T>>,
}

impl<R: Ratchet, T: PlatformOps> SessionAliveTracker<R, T> {
    /// Whether anything still holds the session.
    pub(crate) fn is_held(&self) -> bool {
        self.weak.strong_count() > 0
    }

    #[cfg(not(target_family = "wasm"))]
    pub(crate) fn alive(&self) -> bool {
        if self.weak.strong_count() > 0 {
            true
        } else {
            log::warn!(target: "citadel", "Session no longer alive — short-circuiting task");
            false
        }
    }
}

impl<R: Ratchet, T: PlatformOps> From<CitadelSessionInner<R, T>> for CitadelSession<R, T> {
    fn from(inner: CitadelSessionInner<R, T>) -> Self {
        #[cfg(not(feature = "multi-threaded"))]
        {
            Self {
                inner: std::rc::Rc::new(inner),
            }
        }

        #[cfg(feature = "multi-threaded")]
        {
            Self {
                inner: std::sync::Arc::new(inner),
            }
        }
    }
}

impl<R: Ratchet, T: PlatformOps> Deref for CitadelSession<R, T> {
    type Target = CitadelSessionInner<R, T>;

    fn deref(&self) -> &Self::Target {
        self.inner.deref()
    }
}

/// Structure for holding and keep track of packets, as well as basic connection information
#[allow(unused)]
pub struct CitadelSessionInner<R: Ratchet, T: PlatformOps> {
    pub(super) session_cid: DualRwLock<Option<u64>>,
    pub(super) kernel_ticket: DualCell<Ticket>,
    /// Ticket of an application-initiated C2S disconnect (STAGE0 sent, FINAL not yet processed).
    /// If the session ends for ANY reason while this is set, the D/C signal must resolve the
    /// caller's `disconnect()` future with this ticket (and as a success — the session is gone,
    /// which is what the caller asked for). Without it, a lost FINAL leaves `disconnect().await`
    /// waiting on a ticket that never arrives (CI reconnect-wedge: `reconnection_p2p_one_c2s`).
    pub(super) pending_c2s_disconnect_ticket: DualRwLock<Option<Ticket>>,
    pub(super) remote_peer: SocketAddr,
    /// This session's entry in the session manager's provisional connections until it is upgraded.
    pub(super) provisional_key: crate::proto::session_manager::ProvisionalKey,
    /// A registration's server WebSocket URL, recorded in the new account once it exists.
    pub(super) endpoint_to_persist: Option<citadel_io::WebSocketEndpoint>,
    // Sends results directly to the kernel
    pub(super) kernel_tx: UnboundedSender<NodeResult<R>>,
    pub(super) to_primary_stream: DualLateInit<Option<OutboundPrimaryStreamSender>>,
    // Setting this will determine what algorithm is used during the DO_CONNECT stage
    pub(super) session_manager: CitadelSessionManager<R, T>,
    pub(super) state: DualCell<SessionState>,
    pub(super) state_container: StateContainer<R>,
    pub(super) account_manager: AccountManager<R, R>,
    pub(super) time_tracker: TimeTracker,
    pub(super) local_node_type: NodeType,
    pub(super) remote_node_type: Option<NodeType>,
    pub(super) local_bind_addr: SocketAddr,
    pub(super) do_static_hr_refresh_atexit: DualCell<bool>,
    /// Set once this session is upgraded from provisional into the session map, i.e. it has
    /// authenticated and owns its CID. A session that never got that far must not run the
    /// account-level teardown: it would reset the session crypto and peer-layer state of the
    /// account's admitted session, which it shares.
    pub(super) admitted: DualCell<bool>,
    /// The device this session signed in as, set with `admitted`: with its CID, the session's
    /// key in the session map (`session_map`).
    pub(super) device: DualRwLock<Option<citadel_user::device_cert::DeviceId>>,
    /// Server side: the resume tokens that show a later login to be this session's own client.
    pub(super) resume: DualRwLock<HeldSessionResume>,
    pub(super) dc_signal_sender: DualRwLock<Option<UnboundedSender<NodeResult<R>>>>,
    pub(super) is_server: bool,
    pub(super) stopper_tx: DualRwLock<citadel_io::tokio::sync::broadcast::Sender<()>>,
    pub(super) queue_handle: DualLateInit<SessionQueueWorkerHandle<R>>,
    pub(super) peer_only_connect_protocol: DualRwLock<Option<ConnectProtocol>>,
    pub(super) primary_stream_quic_conn: DualRwLock<Option<Connection>>,
    pub(super) local_nat_type: NatType,
    pub(super) adjacent_nat_type: DualLateInit<Option<NatType>>,
    pub(super) connect_mode: DualRwLock<Option<ConnectMode>>,
    pub(super) client_config: T::ClientConfig,
    pub(super) hypernode_peer_layer: CitadelNodePeerLayer<R>,
    pub(super) stun_servers: citadel_wire::stun_servers::StunServers,
    /// When a direct P2P route is trusted, and when it is demoted to the server relay.
    pub(super) turn_servers: Option<Vec<TurnServerConfig>>,
    pub(super) direct_path: crate::proto::peer::direct_probe::DirectPathPolicy,
    /// The most security layers this node builds a link with: every level read from the wire
    /// is checked against it before anything is built.
    pub(crate) max_security_level: citadel_types::crypto::MaxSecurityLevel,
    /// Server side: this server's path policy (see `proto::path_policy`). `None` on a client,
    /// and on a server built without one.
    pub(super) path_policy: Option<citadel_types::proto::PathPolicy>,
    /// Server side: the WebSocket URL browsers reach this server at, told at connect.
    pub(super) web_endpoint: Option<citadel_io::WebSocketEndpoint>,
    pub(super) init_time: Instant,
    /// When this login must have connected by: counted from when it began (the client's request,
    /// the server's accept), so the client's passes first.
    pub(super) login_deadline: crate::proto::link::LoginDeadline,
    pub(super) file_transfer_compatible: DualLateInit<bool>,
    pub(super) session_password: PreSharedKey,
    pub(super) header_obfuscator_settings: HeaderObfuscatorSettings,
    // An incoming connection may be attempting to connect create a new session while the current session is dropping. In this case,
    // the (only first!) incoming connection places a sender with the intent that its sender gets awaited and returns once the session
    // drops along with the drop_listener. This is to stop race conditions when higher-level applications try to connect right after disconnecting.
    pub(super) drop_listener: DualRwLock<Option<citadel_io::tokio::sync::oneshot::Sender<()>>>,
    /// This session's place in the node's [`SessionLedger`](crate::proto::session_ledger::SessionLedger), given back when it drops.
    _hold: crate::proto::session_ledger::SessionHold,
    /// Disconnect signal tracker - cloned from session_manager at construction time
    /// to avoid needing to lock session_manager during Drop (which would cause deadlock)
    pub(super) disconnect_tracker: DisconnectSignalTracker,
    /// Client side: liveness probes awaiting the server's reply (see `proto::server_probe`).
    pub(super) server_probes: crate::proto::server_probe::ServerProbes,
    /// Client side, over a WebSocket: asks the transport for a ping alongside each probe.
    pub(super) ws_pinger: DualRwLock<Option<crate::proto::misc::ws_ping::WsPinger>>,
    /// Client side: this session's group messages written and not yet answered by the server.
    pub(crate) group_send_window: std::sync::Arc<crate::proto::peer::group_send_window::SendWindow>,
    /// The streams this session runs over, one at a time (`proto::link::swap`).
    pub(crate) link: crate::proto::link::swap::SessionLink<T>,
}

/// allows each session worker to check the state of the session
#[derive(Copy, Clone, PartialEq, Debug, NoUninit)]
#[repr(u8)]
pub enum SessionState {
    /// In impersonal mode, the primary socket may receive a new stream. This category implies that
    /// the next packet should be a welcome packet with information implying if it is already registered
    /// or if it needs to register
    SocketJustOpened,
    /// If the endpoint does not have an implicated CID with the current node, then registration must occur.
    /// This will imply the use of standard encryption to get the hyperencrypted entropy_bank over the wire
    NeedsRegister,
    /// The system just initiated, and needs to begin the session
    NeedsConnect,
    /// The system has begun the connection process, and is now waiting for a response from the remote server
    ConnectionProcess,
    /// The hypernode is connected to the remote peer, and can now send information
    Connected,
    /// The hypernode is in the process of disconnecting. Allows incoming connections for this session wait for the session to be closed
    Disconnecting,
}

#[derive(Debug, Clone)]
#[allow(variant_size_differences)]
pub enum HdpSessionInitMode {
    Connect(AuthenticationRequest),
    /// The optional endpoint is the server's WebSocket URL (see `RegisterToHypernode::endpoint`),
    /// the optional password is for a post-quantum registration (see
    /// `RegisterToHypernode::password`), the optional token is its admission token (see
    /// `RegisterToHypernode::admission`), and the last is the recovery phrase's domain (see
    /// `RegisterToHypernode::recovery_domain`).
    Register(
        SocketAddr,
        ProposedCredentials,
        Option<citadel_io::WebSocketEndpoint>,
        Option<SecBuffer>,
        Option<citadel_user::auth::pq::admission::AdmissionToken>,
        Option<String>,
    ),
    /// A new device's recovery of an account (`pq_sign_in::recover`) or enrolment in one
    /// (`pq_sign_in::enrol`), with the server's WebSocket URL when it is reached through one.
    NewDevice(
        SocketAddr,
        Option<citadel_io::WebSocketEndpoint>,
        crate::proto::node_request::NewDeviceAsk,
    ),
}

pub(crate) struct SessionInitParams<R: Ratchet, T: PlatformOps> {
    pub hold: crate::proto::session_ledger::SessionHold,
    pub local_nat_type: NatType,
    pub citadel_remote: NodeRemote<R>,
    pub local_bind_addr: SocketAddr,
    pub local_node_type: NodeType,
    pub kernel_tx: UnboundedSender<NodeResult<R>>,
    pub session_manager: CitadelSessionManager<R, T>,
    pub account_manager: AccountManager<R, R>,
    pub time_tracker: TimeTracker,
    pub remote_peer: SocketAddr,
    pub provisional_key: crate::proto::session_manager::ProvisionalKey,
    pub init_ticket: Ticket,
    pub client_config: T::ClientConfig,
    pub hypernode_peer_layer: CitadelNodePeerLayer<R>,
    // this is set only when a local client is attempting to start an outbound session
    pub client_only_settings: Option<ClientOnlySessionInitSettings<R>>,
    pub stun_servers: citadel_wire::stun_servers::StunServers,
    /// When a direct P2P route is trusted, and when it is demoted to the server relay.
    pub turn_servers: Option<Vec<TurnServerConfig>>,
    pub direct_path: crate::proto::peer::direct_probe::DirectPathPolicy,
    pub max_security_level: citadel_types::crypto::MaxSecurityLevel,
    pub revfs_keys: Option<citadel_crypt::revfs_seal::RevfsKeys>,
    pub p2p_kex_identity: Option<crate::proto::peer::kex_auth::P2pKexIdentities>,
    pub init_time: Instant,
    pub login_deadline: crate::proto::link::LoginDeadline,
    /// A managed node's C2S journal bounds (`proto::link::journal`); `None` on a legacy node.
    pub journal: Option<citadel_link::JournalPolicy>,
    pub session_password: PreSharedKey,
    pub server_only_session_init_settings: Option<ServerOnlySessionInitSettings>,
    /// Disconnect signal tracker - passed in to avoid needing to lock session_manager during construction
    pub disconnect_tracker: DisconnectSignalTracker,
}

pub(crate) struct ClientOnlySessionInitSettings<R: Ratchet> {
    pub init_mode: HdpSessionInitMode,
    pub peer_only_connect_proto: ConnectProtocol,
    pub cnac: Option<ClientNetworkAccount<R, R>>,
    pub proposed_credentials: ProposedCredentials,
    pub udp_mode: UdpMode,
    pub keep_alive_timeout_ns: i64,
    pub security_settings: SessionSecuritySettings,
    pub connect_mode: Option<ConnectMode>,
    /// How the server was dialled, so a managed session can dial it again to reattach.
    pub heal_dial: crate::proto::link::reattach::heal::HealDial,
}

#[derive(Clone, Default)]
pub struct ServerOnlySessionInitSettings {
    // Only useful for the header obfuscator settings
    pub declared_header_obfuscation_setting: HeaderObfuscatorSettings,
    pub declared_pre_shared_key: Option<PreSharedKey>,
    /// The server's path precedence (see [`PathPolicy`](citadel_types::proto::PathPolicy)),
    /// sent to each client at connect and stamped into peer key exchanges. `None` only on a node
    /// built without one, such as the server role of a serverless pair, whose peers then plan
    /// their paths themselves.
    pub path_policy: Option<citadel_types::proto::PathPolicy>,
    /// The server's limits (see [`ServerLimits`](crate::proto::server_limits::ServerLimits)).
    /// `None` only on a node built without them, such as the server role of a serverless pair,
    /// which takes its one connection.
    pub limits: Option<crate::proto::server_limits::ServerLimits>,
    /// What the server holds for a group member that is away.
    pub group_mail: crate::proto::server_limits::GroupMailLimits,
    /// The most a replay group's log may keep. `None`: this server keeps no group's log, and
    /// answers a request for replay `GroupReplayRefusal::NotKept`.
    pub group_log: Option<citadel_types::proto::GroupLogLimits>,
    /// How the server learns that a client has gone. `None` only on a node built without it,
    /// such as the server role of a serverless pair, which keeps the protocol's own window.
    pub keep_alive: Option<crate::proto::keep_alive_policy::KeepAlivePolicy>,
    /// The WebSocket URL browsers reach this server at, told to each client at connect so an
    /// account made over TCP can be continued from a browser. `None`: no browser endpoint.
    pub web_endpoint: Option<citadel_io::WebSocketEndpoint>,
}

/// TURN server configuration for NAT traversal relay.
///
/// TURN servers act as relay points when direct peer-to-peer connections
/// fail due to restrictive NAT configurations. Unlike STUN (which only
/// helps discover the public address), TURN actively relays traffic.
#[derive(Clone, Debug)]
pub struct TurnServerConfig {
    /// TURN server URL, e.g. `"turn:turn.example.com:3478"` or `"turns:turn.example.com:443"`.
    pub url: String,
    /// Username for TURN authentication.
    pub username: String,
    /// Credential (password) for TURN authentication.
    pub credential: String,
}

impl<R: Ratchet, T: PlatformOps> CitadelSession<R, T> {
    pub(crate) fn new(
        session_init_params: SessionInitParams<R, T>,
    ) -> Result<(citadel_io::tokio::sync::broadcast::Sender<()>, Self), NetworkError> {
        let (stopper_tx, _stopper_rx) = citadel_io::tokio::sync::broadcast::channel(10);
        let client_only_settings = &session_init_params.client_only_settings;
        let is_server = client_only_settings.is_none();
        assert_ne!(
            client_only_settings.is_some(),
            session_init_params
                .server_only_session_init_settings
                .is_some(),
            "Must have either a client or a server"
        );

        let endpoint_to_persist = match session_init_params
            .client_only_settings
            .as_ref()
            .map(|r| &r.init_mode)
        {
            Some(HdpSessionInitMode::Register(_, _, endpoint, _, _, _))
            | Some(HdpSessionInitMode::NewDevice(_, endpoint, _)) => endpoint.clone(),
            _ => None,
        };

        let (cnac, state, session_cid) =
            if let Some(client_init_settings) = &session_init_params.client_only_settings {
                match &client_init_settings.init_mode {
                    HdpSessionInitMode::Connect(auth) => {
                        match auth {
                            AuthenticationRequest::Credentialed { .. }
                            | AuthenticationRequest::SignIn { .. } => {
                                let cnac = client_init_settings
                                    .cnac
                                    .clone()
                                    .ok_or(error!(ErrorCode::SessionClientNotLoaded))?;
                                let cid = cnac.get_cid();
                                (Some(cnac), SessionState::NeedsConnect, Some(cid))
                            }

                            AuthenticationRequest::Passwordless { .. } => {
                                // register will redirect to preconnect afterwards
                                (None, SessionState::NeedsRegister, None)
                            }
                        }
                    }

                    HdpSessionInitMode::Register(..) | HdpSessionInitMode::NewDevice(..) => {
                        (None, SessionState::NeedsRegister, None)
                    }
                }
            } else {
                (None, SessionState::SocketJustOpened, None)
            };

        let header_obfuscator_settings =
            if let Some(client_settings) = client_only_settings.as_ref() {
                client_settings.security_settings.header_obfuscator_settings
            } else {
                let server_settings = session_init_params
                    .server_only_session_init_settings
                    .as_ref()
                    .expect("Should be safe to unwrap");
                server_settings.declared_header_obfuscation_setting
            };

        let state = DualCell::from(state);
        let timestamp = session_init_params.time_tracker.get_global_time_ns();
        let hypernode_peer_layer = session_init_params.hypernode_peer_layer;
        let connect_mode = client_only_settings.as_ref().and_then(|r| r.connect_mode);
        let link = crate::proto::link::swap::SessionLink::new(
            client_only_settings.as_ref().map(|r| r.heal_dial.clone()),
            session_init_params
                .journal
                .map(crate::proto::link::journal::LinkLedger::new),
        );
        let local_nat_type = session_init_params.local_nat_type;
        let kernel_tx = session_init_params.kernel_tx;
        let peer_only_connect_protocol = client_only_settings
            .as_ref()
            .map(|r| r.peer_only_connect_proto.clone())
            .into();
        let hold = session_init_params.hold;
        let ledger = hold.ledger();
        let local_bind_addr = session_init_params.local_bind_addr;
        let local_node_type = session_init_params.local_node_type;
        let remote_node_type = None;
        let time_tracker = session_init_params.time_tracker;
        let kernel_ticket = session_init_params.init_ticket;
        let remote_peer = session_init_params.remote_peer;
        let provisional_key = session_init_params.provisional_key;
        let session_manager = session_init_params.session_manager;
        let hdp_remote = session_init_params.citadel_remote;
        let session_security_settings = client_only_settings.as_ref().map(|r| r.security_settings);
        let udp_mode = client_only_settings
            .as_ref()
            .map(|r| r.udp_mode)
            .unwrap_or(UdpMode::Disabled);
        let account_manager = session_init_params.account_manager;
        let client_config = session_init_params.client_config;
        let keep_alive_timeout_ns = client_only_settings
            .as_ref()
            .map(|r| r.keep_alive_timeout_ns)
            .unwrap_or(KEEP_ALIVE_TIMEOUT_NS);
        let stun_servers = session_init_params.stun_servers;
        let turn_servers = session_init_params.turn_servers;
        let direct_path = session_init_params.direct_path;
        let max_security_level = session_init_params.max_security_level;
        let revfs_keys = session_init_params.revfs_keys;
        let p2p_kex_identity = session_init_params.p2p_kex_identity;
        let path_policy = session_init_params
            .server_only_session_init_settings
            .as_ref()
            .and_then(|settings| settings.path_policy.clone());
        let web_endpoint = session_init_params
            .server_only_session_init_settings
            .as_ref()
            .and_then(|settings| settings.web_endpoint.clone());
        let keep_alive_policy = session_init_params
            .server_only_session_init_settings
            .as_ref()
            .and_then(|settings| settings.keep_alive);
        let init_time = session_init_params.init_time;
        let login_deadline = session_init_params.login_deadline;
        let session_password = session_init_params.session_password;
        // Use disconnect_tracker passed in through params to avoid needing to lock
        // session_manager during construction (which would cause RefCell double-borrow panic)
        let disconnect_tracker = session_init_params.disconnect_tracker;

        let mut inner = CitadelSessionInner {
            header_obfuscator_settings,
            hypernode_peer_layer,
            connect_mode: DualRwLock::from(connect_mode),
            primary_stream_quic_conn: DualRwLock::from(None),
            local_nat_type,
            adjacent_nat_type: DualLateInit::default(),
            do_static_hr_refresh_atexit: true.into(),
            admitted: false.into(),
            device: DualRwLock::from(None),
            resume: DualRwLock::from(HeldSessionResume::default()),
            dc_signal_sender: DualRwLock::from(Some(kernel_tx.clone())),
            peer_only_connect_protocol,
            _hold: hold,
            local_bind_addr,
            local_node_type,
            remote_node_type,
            session_cid: DualRwLock::from(session_cid),
            time_tracker,
            kernel_ticket: kernel_ticket.into(),
            pending_c2s_disconnect_ticket: DualRwLock::from(None),
            remote_peer,
            provisional_key,
            endpoint_to_persist,
            kernel_tx: kernel_tx.clone(),
            session_manager,
            state_container: StateContainerInner::create(
                kernel_tx,
                hdp_remote,
                keep_alive_timeout_ns,
                state.clone(),
                cnac,
                time_tracker,
                session_security_settings,
                is_server,
                TransferStats::new(timestamp, 0),
                udp_mode,
                ledger,
                revfs_keys,
                p2p_kex_identity,
            ),
            to_primary_stream: DualLateInit::default(),
            state,
            account_manager,
            is_server,
            stopper_tx: stopper_tx.clone().into(),
            queue_handle: DualLateInit::default(),
            client_config,
            stun_servers,
            turn_servers,
            direct_path,
            max_security_level,
            path_policy,
            web_endpoint,
            init_time,
            login_deadline,
            file_transfer_compatible: DualLateInit::default(),
            drop_listener: DualRwLock::from(None),
            session_password,
            server_probes: Default::default(),
            ws_pinger: DualRwLock::from(None),
            disconnect_tracker,
            group_send_window: crate::proto::peer::group_send_window::SendWindow::new(
                crate::proto::peer::group_send_window::GROUP_SEND_WINDOW,
            ),
            link,
        };

        inner_mut_state!(inner.state_container).keep_alive_policy = keep_alive_policy;

        if let Some(client_only_settings) = session_init_params.client_only_settings {
            crate::proto::pq_sign_in::store_offered(
                &mut inner_mut_state!(inner.state_container),
                &client_only_settings.init_mode,
            );
            inner.store_proposed_credentials(client_only_settings.proposed_credentials);
        }

        Ok((stopper_tx, Self::from(inner)))
    }

    /// Once the [CitadelSession] is created, it can then be executed to begin handling a periodic connection handler.
    /// This will automatically stop running once the internal state is set to Disconnected
    /// `tcp_stream`: this goes to the adjacent HyperNode
    /// `p2p_listener`: This is TCP listener bound to the same local_addr as tcp_stream. Required for TCP hole-punching
    #[cfg_attr(
        feature = "localhost-testing",
        tracing::instrument(level = "trace", target = "citadel", skip_all, ret, err(Debug))
    )]
    pub(crate) async fn execute(
        &self,
        primary_stream: T::Stream,
        peer_addr: SocketAddr,
        preface: Option<crate::proto::link::reattach::frame::Preface>,
    ) -> Result<Option<u64>, (NetworkError, Option<u64>)> {
        log::trace!(target: "citadel", "HdpSession is executing ...");
        let this = self.clone();
        let this_outbound = self.clone();
        let this_links = self.clone();
        let this_queue_worker = self.clone();
        let this_close = self.clone();

        let (session_future, handle_zero_state, session_cid, queue_worker_handle, login_deadline) = {
            // A server's streams take its own per-stream limit and also count against its total.
            let (primary_outbound_tx, primary_outbound_rx) =
                match this.session_manager.server_load() {
                    Some(load) => budgeted_primary_channel(
                        load.limits.outbound_queued_per_stream.get(),
                        Some(load.outbound_total()),
                    ),
                    None => budgeted_primary_channel(MAX_QUEUED_OUTBOUND_BYTES, None),
                };

            this.to_primary_stream
                .set_once(Some(primary_outbound_tx.clone()));

            let timestamp = this.time_tracker.get_global_time_ns();
            let cnac_opt = inner_state!(this.state_container).cnac.clone();
            let session_cid = this.session_cid.clone();
            let persistence_handler = this.account_manager.get_persistence_handler().clone();

            let stopper = inner!(this.stopper_tx).subscribe();

            // The server meters what it relays by class; a client also attributes its relayed
            // P2P packets to their connections.
            let relayed_connections =
                (!this.is_server).then(|| inner_state!(this.state_container).relay_index.clone());
            let meter = StreamMeter::ClientServer(C2sMeter::new(
                this.session_manager.traffic(),
                relayed_connections,
            ));

            let login_deadline = this.login_deadline.clone();
            let queue_worker_future =
                Self::execute_queue_worker(this_queue_worker, login_deadline.clone());
            let handle_zero_state = Self::handle_zero_state(
                None,
                persistence_handler,
                primary_outbound_tx,
                this_outbound,
                this.state.get(),
                timestamp,
                cnac_opt,
            );

            // The writer, the stopper and the reader of each stream in turn (`link::swap`). A
            // stream's end ends the session unless a managed node holds it for a new stream.
            let session_future = spawn_handle!(crate::proto::link::swap::run_links(
                this_links,
                primary_stream,
                preface,
                primary_outbound_rx,
                meter,
                stopper,
            ));

            //let session_future = futures::future::try_join4(writer_future, reader_future, timer_future, socket_loader_future);

            // this will automatically drop when getting polled, because it tries upgrading a Weak reference to the session
            // as such, if it cannot, it will end the future. We do this to ensure there is no deadlocking.
            // We now spawn this future independently in order to fix a deadlocking bug in multi-threaded mode. By spawning a
            // separate task, we solve the issue of re-entrancing of mutex
            let queue_worker_handle = spawn_handle!(queue_worker_future);

            (
                session_future,
                handle_zero_state,
                session_cid,
                queue_worker_handle,
                login_deadline,
            )
        };

        if let Err(err) = handle_zero_state.await {
            let err =
                format!("Unable to proceed past session zero-state. Stopping session: {err:?}");
            return Err((NetworkError::generic(err), session_cid.get()));
        }

        let mut session_future = session_future;
        let res = citadel_io::tokio::select! {
            res = &mut session_future => res.map_err(|err| (NetworkError::generic(err.to_string()), None))?,
            worker = queue_worker_handle => {
                if let Some(timeout) = this_close.login_deadline_passed() {
                    return Err((timeout, session_cid.get()));
                }
                // `Ok` is the worker seeing its session end: it has fired the stopper, so the
                // session's own future ends next. Awaiting it, rather than dropping (aborting)
                // it, lets the reply the ending session is flushing leave first.
                if matches!(worker, Ok(Ok(()))) {
                    session_future.await.map_err(|err| (NetworkError::generic(err.to_string()), None))?
                } else {
                    // A task asked the worker to end the session, or the worker failed. If
                    // strong_count > 1 the session is still held elsewhere: unexpected.
                    let strong_count = this_close.strong_count();
                    if strong_count > 1 {
                        log::error!(target: "citadel", "Queue worker ended unexpectedly while session still active (strong_count: {})", strong_count);
                        return Err((error!(ErrorCode::SessionQueueWorkerEnded), session_cid.get()));
                    } else {
                        log::info!(target: "citadel", "Queue worker ended, session cleanup in progress (strong_count: {})", strong_count);
                        return Ok(session_cid.get());
                    }
                }
            }
        };

        // Whichever half noticed first, a session the provisional check ended is reported as the
        // login timeout it was: the check's shutdown also stops the streams.
        if let Some(timeout) = this_close.login_deadline_passed() {
            return Err((timeout, session_cid.get()));
        }

        match res {
            Ok(SessionEnd::Stream) | Err(_)
                if this_close.is_provisional() && login_deadline.passed() =>
            {
                Err((this_close.login_deadline_end(), session_cid.get()))
            }

            Ok(SessionEnd::Stream) if this_close.is_provisional() => {
                // The peer hung up mid-handshake, and nothing has been reported.
                //
                // A clean EOF resolves the read loop as Ok, and the Ok path emits
                // nothing: `send_session_dc_signal` returns early for a CID-less
                // session and Drop disables it for a provisional one. So
                // `remote.register()` — an unbounded `subscription.next()` loop —
                // waited on a stream that would never speak again, and the caller
                // parked for the life of the process.
                //
                // This is the BACKSTOP under the final-reply flush above, not a
                // duplicate of it. The flush decides whether the caller learns
                // the server's actual reason; this decides whether the caller
                // learns anything at all. It was briefly removed for being
                // unmeasurable — disabling it alone left the suite green, because
                // with the flush working the ordinary RegisterFailure path
                // answers first — and CI then produced the case the local
                // controls could not: on a loaded Linux runner the flush lost its
                // race, the client saw a bare EOF, and the test hung for its full
                // 20s budget. The measuring control is disabling BOTH.
                //
                // Scoped to a provisional session ended by the STREAM. A
                // successful registration ends provisional too, but via
                // `session.shutdown()` — the Deliberate arm — after RegisterOkay
                // has already been sent.
                let reason = "The connection ended before the handshake completed";
                log::warn!(target: "citadel", "[DC_SIGNAL:execute] provisional session ended by peer | cid: {:?} | is_server: {}", session_cid.get(), this_close.is_server);
                Err((NetworkError::generic(reason), session_cid.get()))
            }

            Ok(_) => {
                log::trace!(target: "citadel", "Done EXECUTING sess (Ok(())) | cid: {:?} | is_server: {}", this_close.session_cid.get(), this_close.is_server);
                Ok(session_cid.get())
            }

            Err(err) => {
                let ticket = this_close.kernel_ticket.get();
                let reason = err.to_string();
                let cid = session_cid.get();

                log::trace!(target: "citadel", "Session {} connected to {} is ending! Reason: {}. (strong count: {})", ticket.0, peer_addr, reason.as_str(), this_close.strong_count());

                log::warn!(target: "citadel", "[DC_SIGNAL:execute] C2S session ending | cid: {:?} | ticket: {} | reason: {} | strong_count: {} | is_provisional: {}",
                    cid, ticket.0, reason.as_str(), this_close.strong_count(), this_close.is_provisional());
                // `None`, not `Some(ticket)` — `ticket` here is the KERNEL
                // ticket, and passing it takes the `(Some(explicit), _)` branch
                // in `send_session_dc_signal`, which is precisely the branch
                // that skips `pending_c2s_disconnect_ticket`.
                //
                // That field exists for this exact situation, and its own
                // comment says so: "an application-initiated disconnect must
                // resolve with ITS ticket even when the session ends abruptly
                // (lost FINAL)". This arm defeated it. So when the stream ended
                // between `disconnect()` sending STAGE0 and the FINAL being
                // processed, the signal went to `{kernel_ticket, cid}` — a key
                // nobody holds — and `try_c2s_disconnect` then suppressed the
                // FINAL handler's correctly-ticketed signal as a duplicate. The
                // caller's subscription received NOTHING and timed out after 30s
                // with `RemoteDisconnectEventMissing`.
                //
                // Found by the `[dc-wait]` probe: "the subscription carried 0
                // other event(s)". Zero is what rules out a misrouted Disconnect
                // among live traffic and points at nothing being routed here at
                // all.
                //
                // With `None`, the match resolves `(None, Some(pending))` to the
                // caller's own ticket and reports success — the session is gone,
                // which is what `disconnect()` asked for. With no pending
                // disconnect it falls to `(None, None)` and behaves exactly as
                // before.
                this_close.send_session_dc_signal(None, false, "Inbound stream ending", None);

                Err((err, cid))
            }
        }
    }

    /// The provisional check ended this session, still unconnected, at its login deadline. That
    /// end used to reach the caller as the queue worker stopping ("Queue worker ended
    /// unexpectedly", "Session dropped") or as the stream closing, so a login that was only slow
    /// read as a crash. It is a timeout, and says which deadline.
    fn login_deadline_passed(&self) -> Option<NetworkError> {
        inner_state!(self.state_container)
            .connect_state
            .login_deadline_passed
            .then(|| self.login_deadline_end())
    }

    fn login_deadline_end(&self) -> NetworkError {
        log::warn!(target: "citadel", "Session not connected within its login deadline ({LOGIN_EXPIRATION_TIME:?}); ending it");
        crate::proto::link::login_deadline_error()
    }

    /// Before going through the usual flow, check to see if we need to initiate either a stage0 REGISTER or CONNECT packet
    #[cfg_attr(
        feature = "localhost-testing",
        tracing::instrument(level = "trace", target = "citadel", skip_all, ret, err(Debug))
    )]
    async fn handle_zero_state(
        zero_packet: Option<BytesMut>,
        persistence_handler: PersistenceHandler<R, R>,
        to_outbound: OutboundPrimaryStreamSender,
        session: CitadelSession<R, T>,
        state: SessionState,
        timestamp: i64,
        cnac: Option<ClientNetworkAccount<R, R>>,
    ) -> Result<(), NetworkError> {
        if let Some(zero) = zero_packet {
            to_outbound
                .unbounded_send(zero)
                .map_err(|_| error!(ErrorCode::SessionWriterStreamCorrupted))?;
        }

        match state {
            SessionState::NeedsRegister => {
                log::trace!(target: "citadel", "Beginning registration subroutine");
                let mut state_container = inner_mut_state!(session.state_container);
                let session_security_settings = state_container.session_security_settings.unwrap();
                let ticket = session.kernel_ticket.get();
                let proposed_username = state_container
                    .connect_state
                    .proposed_credentials
                    .as_ref()
                    .ok_or(error!(ErrorCode::SessionProposedCredentialsNotLoaded))?
                    .username();
                let proposed_cid = persistence_handler.get_cid_by_username(proposed_username);
                let passwordless = state_container
                    .register_state
                    .transient_mode
                    .ok_or(error!(ErrorCode::SessionPasswordlessStateNotLoaded))?;
                // we supply 0,0 for cid and new entropy_bank vers by default, even though it will be reset by bob
                let alice_constructor =
                    <R::Constructor as EndpointRatchetConstructor<R>>::new_alice(
                        ConstructorOpts::new_vec_init(
                            session_security_settings.crypto_params,
                            session_security_settings.security_level,
                        ),
                        proposed_cid,
                        0,
                    )
                    .ok_or(error!(ErrorCode::SessionAliceRatchetConstructionFailed))?;

                state_container.register_state.last_packet_time = Some(Instant::now());
                log::trace!(target: "citadel", "Running stage0 alice");
                let transfer = alice_constructor
                    .stage0_alice()
                    .ok_or(error!(ErrorCode::SessionAliceToBobTransferFailed))?;

                let stage0_register_packet = packet_crafter::do_register::craft_stage0::<R>(
                    session_security_settings.crypto_params.into(),
                    timestamp,
                    transfer,
                    passwordless,
                    proposed_cid,
                    ticket,
                );
                crate::proto::pq_sign_in::recover::client::on_stage0_sent(
                    &mut state_container,
                    &stage0_register_packet,
                );
                to_outbound
                    .unbounded_send(stage0_register_packet)
                    .map_err(|_| error!(ErrorCode::SessionWriterStreamCorrupted))?;

                state_container.register_state.constructor = Some(alice_constructor);
                log::trace!(target: "citadel", "Successfully sent stage0 register packet outbound");
            }

            SessionState::NeedsConnect => {
                Self::begin_connect(&session, cnac.as_ref().unwrap())?;
            }

            // This implies this node received a new incoming connection. It is up to the other node, Alice, to send a stage 0 packet
            SessionState::SocketJustOpened => {
                log::trace!(target: "citadel", "No actions needed on primary TCP port; beginning outbound listening subroutine ...");
                // If somebody makes a connection to this node, but doesn't send anything, we need a way to remove
                // such a stale connection. By setting the value below, we ensure the possibility that the session
                // timer removes it
                inner_mut_state!(session.state_container)
                    .connect_state
                    .last_packet_time = Some(Instant::now());
            }

            _ => {
                log::error!(target: "citadel", "Invalid initial state. Check program logic");
                std::process::exit(-1);
            }
        }

        Ok(())
    }

    pub(crate) fn begin_connect(
        session: &CitadelSession<R, T>,
        cnac: &ClientNetworkAccount<R, R>,
    ) -> Result<(), NetworkError> {
        log::trace!(target: "citadel", "Beginning pre-connect subroutine");
        session.state.set(SessionState::NeedsConnect);
        let connect_mode = (*inner!(session.connect_mode))
            .ok_or(error!(ErrorCode::SessionConnectModeNotLoaded))?;
        let mut state_container = inner_mut_state!(session.state_container);
        state_container.store_session_password(C2S_IDENTITY_CID, session.session_password.clone());

        let udp_mode = state_container.udp_mode;
        let timestamp = session.time_tracker.get_global_time_ns();
        let session_security_settings = state_container.session_security_settings.unwrap();
        let peer_only_connect_mode = session.peer_only_connect_protocol.get().unwrap();
        let ticket = session.kernel_ticket.get();
        // reset the toolset's ARA
        let static_aux_hr = &cnac.refresh_static_ratchet();
        // security level inside static hr may not be what the declared session security level for this session is. Session security level can be no higher than the initial static HR level, since the chain requires recursion from the initial value
        let registered_level = static_aux_hr.get_default_security_level();
        let _ = static_aux_hr
            .verify_level(Some(session_security_settings.security_level))
            .map_err(|_| {
                error!(
                    ErrorCode::SessionSecurityExceedsRegistration,
                    citadel_io::Dbg(session_security_settings.security_level),
                    citadel_io::Dbg(registered_level),
                    citadel_io::Dbg(registered_level)
                )
            })?;
        let opts = static_aux_hr
            .get_next_constructor_opts()
            .into_iter()
            .take((session_security_settings.security_level.value() + 1) as usize)
            .collect();
        let alice_constructor =
            <R::Constructor as EndpointRatchetConstructor<R>>::new_alice(opts, cnac.get_cid(), 0)
                .ok_or(error!(ErrorCode::SessionAliceRatchetConstructionFailed))?;
        let transfer = alice_constructor
            .stage0_alice()
            .ok_or(error!(ErrorCode::SessionAliceToBobTransferFailed))?;
        let nat_type = session.local_nat_type.clone();

        if udp_mode == UdpMode::Enabled {
            state_container.pre_connect_state.udp_channel_oneshot_tx = UdpChannelSender::default();
        } else {
            state_container.pre_connect_state.udp_channel_oneshot_tx = UdpChannelSender::empty();
        }

        // NEXT STEP: check preconnect, and update internal security-level recv side to the security level found in transfer to ensure all future packages are at that security-level
        let syn = packet_crafter::pre_connect::craft_syn(
            static_aux_hr,
            transfer,
            nat_type,
            udp_mode,
            timestamp,
            state_container.keep_alive_timeout_ns,
            // SYN and SYN_ACK use the static ratchet at its full, registered depth
            registered_level,
            session_security_settings,
            peer_only_connect_mode,
            connect_mode,
            ticket,
        );

        state_container.pre_connect_state.last_stage =
            packet_flags::cmd::aux::do_preconnect::SYN_ACK;
        state_container.pre_connect_state.constructor = Some(alice_constructor);
        state_container.connect_state.connect_mode = Some(connect_mode);

        session.send_to_primary_stream(None, syn)?;

        log::trace!(target: "citadel", "Successfully sent SYN pre-connect packet");
        Ok(())
    }

    #[cfg_attr(
        feature = "localhost-testing",
        tracing::instrument(level = "trace", target = "citadel", skip_all, ret, err(Debug))
    )]
    pub(crate) async fn outbound_stream<
        S: citadel_io::tokio::io::AsyncWrite
            + citadel_io::tokio::io::AsyncRead
            + Unpin
            + crate::macros::ContextRequirements
            + 'static,
    >(
        mut primary_outbound_rx: OutboundPrimaryStreamReceiver,
        writer: misc::PrimaryStreamWriter<S>,
        header_obfuscator: HeaderObfuscator,
        meter: StreamMeter,
    ) -> Result<(), NetworkError> {
        Self::write_outbound(
            &mut primary_outbound_rx,
            writer,
            header_obfuscator,
            meter,
            None,
        )
        .await
    }

    /// Writes what `primary_outbound_rx` yields to `writer`, leaving the receiver to the caller so
    /// whatever is still queued when the stream ends can go out over the next one.
    pub(crate) async fn write_outbound<
        S: citadel_io::tokio::io::AsyncWrite
            + citadel_io::tokio::io::AsyncRead
            + Unpin
            + crate::macros::ContextRequirements
            + 'static,
    >(
        primary_outbound_rx: &mut OutboundPrimaryStreamReceiver,
        mut writer: misc::PrimaryStreamWriter<S>,
        mut header_obfuscator: HeaderObfuscator,
        meter: StreamMeter,
        mut journal: Option<crate::proto::link::journal::WriterJournal<'_>>,
    ) -> Result<(), NetworkError> {
        let to_net_err = |err: std::io::Error| NetworkError::generic(err.to_string());

        if let Some(first_packet) = header_obfuscator.first_packet.take() {
            log::trace!(target: "citadel", "[Header Obfuscator] Sending first key packet {:?} of len {}", &first_packet.as_bytes()[..HDP_HEADER_BYTE_LEN.min(first_packet.len())], first_packet.len());
            // The key packet must reach the peer before subsequent ciphered headers, so
            // flush it immediately rather than batching it with later traffic.
            writer
                .write_raw_frame(first_packet.freeze())
                .await
                .map_err(to_net_err)?;
            writer.flush().await.map_err(to_net_err)?;
        }

        // Max packets drained into one flushed burst. Bounds how long the drain loop can
        // run without yielding: the outbound writer and the inbound reader share a single
        // task via `select!`, and `rx.next()` resolves synchronously while the channel is
        // saturated, so an unbounded drain would starve the reader and stall protocol
        // ACK/WAVE_ACK processing (deadlocking windowed P2P transfers under QUIC
        // backpressure). 32 keeps writes batched while bounding reader starvation tightly.
        const OUTBOUND_FLUSH_BURST: usize = 32;

        // A reattached stream first sends again what the other end had not received, as it was
        // first sent (`proto::link::journal`).
        let resend = journal
            .as_mut()
            .map(|j| j.take_resend())
            .unwrap_or_default();
        if !resend.is_empty() {
            for packet in resend {
                meter.sent(&packet);
                writer
                    .write_packet(packet, &header_obfuscator)
                    .await
                    .map_err(to_net_err)?;
            }
            writer.flush().await.map_err(to_net_err)?;
        }
        // A frame taken once a reattach fenced this stream is recorded, and goes out over the
        // stream that replaced it; this writer writes nothing more and waits to be dropped.
        let fenced = |packet: &crate::proto::outbound_sender::OutboundPacket| {
            journal.as_ref().is_some_and(|j| !j.took(packet))
        };

        let rx = &mut primary_outbound_rx.0;
        while let Some(packet) = rx.next().await {
            if fenced(&packet) {
                return std::future::pending().await;
            }
            meter.sent(&packet);
            writer
                .write_packet(packet, &header_obfuscator)
                .await
                .map_err(to_net_err)?;
            // Drain a bounded burst of already-queued packets before a single flush, to
            // batch writes the way the old `forward`-into-codec path did.
            let mut burst = 0usize;
            while burst < OUTBOUND_FLUSH_BURST {
                match rx.next().now_or_never() {
                    Some(Some(next)) => {
                        if fenced(&next) {
                            return std::future::pending().await;
                        }
                        meter.sent(&next);
                        writer
                            .write_packet(next, &header_obfuscator)
                            .await
                            .map_err(to_net_err)?;
                        burst += 1;
                    }
                    // Channel empty right now, or closed: stop draining and flush.
                    _ => break,
                }
            }
            writer.flush().await.map_err(to_net_err)?;
            // Cooperatively yield so the inbound reader half makes progress even when the
            // outbound channel stays saturated. Without this, the old codec sink's
            // ~8 KB-buffer flush was the only yield point; the direct writer has none, so a
            // saturated channel would monopolize the shared task and the peer's WAVE_ACKs
            // would never be read — the QUIC P2P stall observed under restricted NAT.
            citadel_io::tokio::task::yield_now().await;
        }

        Ok(())
    }

    /// NOTE: We need to have at least one owning/strong reference to the session. Having the inbound stream own a single strong count makes the most sense
    #[cfg_attr(
        feature = "localhost-testing",
        tracing::instrument(level = "trace", target = "citadel", skip_all, ret, err(Debug))
    )]
    pub(crate) async fn execute_inbound_stream<
        Rd: futures::Stream<Item = std::io::Result<BytesMut>>
            + Unpin
            + crate::macros::ContextRequirements
            + 'static,
    >(
        mut reader: Rd,
        this_main: CitadelSession<R, T>,
        p2p_handle: Option<P2PInboundHandle<R>>,
        header_obfuscator: HeaderObfuscator,
        meter: StreamMeter,
        link_generation: Option<u64>,
    ) -> Result<(), NetworkError> {
        let this_main = &this_main;
        let header_obfuscator = &header_obfuscator;
        let meter = &meter;
        log::trace!(target: "citadel", "HdpSession async inbound-stream subroutine executed");
        let (
            ref remote_peer,
            ref local_primary_port,
            ref session_cid,
            ref kernel_tx,
            ref primary_stream,
            peer,
            is_server,
        ) = if let Some(p2p) = p2p_handle {
            (
                p2p.remote_peer,
                p2p.local_bind_port,
                p2p.session_cid,
                p2p.kernel_tx,
                p2p.to_primary_stream,
                Some((p2p.peer_cid, p2p.p2p_connection_id)),
                false,
            )
        } else {
            let borrow = this_main;
            let remote_peer = borrow.remote_peer;
            let local_primary_port = borrow.local_bind_addr.port();
            let session_cid = borrow.session_cid.clone();
            let kernel_tx = borrow.kernel_tx.clone();
            let primary_stream = borrow.to_primary_stream.clone().unwrap();
            let is_server = borrow.is_server;
            (
                remote_peer,
                local_primary_port,
                session_cid,
                kernel_tx,
                primary_stream,
                None,
                is_server,
            )
        };

        async fn evaluate_result<R: Ratchet, T: PlatformOps>(
            result: Result<PrimaryProcessorResult, NetworkError>,
            primary_stream: &OutboundPrimaryStreamSender,
            kernel_tx: &UnboundedSender<NodeResult<R>>,
            session: &CitadelSession<R, T>,
            cid_opt: Option<u64>,
        ) -> std::io::Result<()> {
            let mut session_closing_error: Option<String> = None;
            match result {
                Ok(PrimaryProcessorResult::ReplyToSender(packet)) => {
                    CitadelSession::<R, T>::send_to_primary_stream_closure(
                        primary_stream,
                        kernel_tx,
                        packet,
                        None,
                        cid_opt,
                    )
                    .map_err(|err| {
                        std::io::Error::other(format!(
                            "Unable to ReplyToSender: {:?}",
                            err.into_string()
                        ))
                    })?;
                }

                Ok(PrimaryProcessorResult::EndSessionAndReplyToSender(packet, err)) => {
                    // Set state to Disconnecting immediately so new connection attempts can wait
                    session.state.set(SessionState::Disconnecting);
                    session_closing_error = Some(err.to_string());
                    // The reply must be on the socket before the reader ends, because ending it
                    // drops the writer. Queued and left to yields and a sleep, it lost the race on
                    // loaded runners and the peer saw a bare EOF instead of the refusal. The same
                    // flush barrier as the disconnect responder's FINAL: acknowledged once the
                    // writer has flushed, bounded for a peer that has stopped reading.
                    if let Ok(sent) = citadel_io::time::timeout(
                        FINAL_REPLY_FLUSH_GRACE,
                        primary_stream.send_and_flush(packet),
                    )
                    .await
                    {
                        sent.map_err(|_| std::io::Error::other("Unable to send the final reply"))?;
                    }
                }

                Err(reason) => {
                    // Set state to Disconnecting immediately so new connection attempts can wait
                    session.state.set(SessionState::Disconnecting);
                    session_closing_error = Some(reason.to_string());
                }

                Ok(PrimaryProcessorResult::EndSession(reason)) => {
                    // Set state to Disconnecting immediately so new connection attempts can wait
                    session.state.set(SessionState::Disconnecting);
                    session_closing_error = Some(reason.to_string());
                }

                Ok(PrimaryProcessorResult::Void) => {
                    // this implies that the packet processor found no reason to return a message
                }
            }

            if let Some(err) = session_closing_error {
                log::error!(target: "citadel", "[PrimaryProcessor] session ending: {err:?} | Session end state: {:?}", session.state.get());
                Err(std::io::Error::other(err))
            } else {
                Ok(())
            }
        }

        fn handle_session_terminating_error<R: Ratchet, T: PlatformOps>(
            session: &CitadelSession<R, T>,
            err: std::io::Error,
            is_server: bool,
            peer: Option<(u64, Ticket)>,
        ) -> SessionShutdownReason {
            const _WINDOWS_FORCE_SHUTDOWN: i32 = 10054;
            const _RST: i32 = 104;
            const _ECONN_RST: i32 = 54; // for macs

            let error = err.raw_os_error().unwrap_or(-1);
            // error != WINDOWS_FORCE_SHUTDOWN && error != RST && error != ECONN_RST &&
            if error != -1 {
                log::error!(target: "citadel", "primary port reader error {}: {err}. is server: {}. P2P: {}", error, is_server, peer.is_some());
            }

            let err_string = err.to_string();

            if err_string.contains(SUCCESS_DISCONNECT) {
                SessionShutdownReason::ProperShutdown
            } else {
                let session_cid = session.session_cid.get().unwrap_or_default();

                if let Some((peer_cid, _)) = peer {
                    // Only the end of a DIRECT route: whether the connection ends with it is
                    // decided by p2p_conn_handler once this reader returns. A live connection
                    // falls back to the server relay and carries on; one that really ends is
                    // reported to the kernel when its vconn drops (the disconnect notifier).
                    // Reporting a Disconnect here told the application a connection had ended
                    // that was still up, and an application that believes it tears down what
                    // was still working -- the channel, the call -- and redials. It also used
                    // up the tracker's one report, silencing the real end that might follow.
                    log::trace!(target: "citadel", "Direct route to peer {peer_cid} ended: {err_string}");
                } else {
                    // C2S disconnect — route through tracker-gated path only.
                    // send_session_dc_signal checks try_c2s_disconnect() and includes
                    // a proper DisconnectToken, preventing duplicate signals.
                    //
                    // `None` for the same reason as `execute`'s error arm: an I/O error
                    // between `disconnect()` sending STAGE0 and FINAL being read (on
                    // Windows, the server's close after FINAL arrives as os error 10053)
                    // must resolve the caller's pending ticket, not the kernel's.
                    log::warn!(target: "citadel", "[DC_SIGNAL:handle_session_terminating_error] C2S terminating | session_cid: {} | reason: {} | strong_count: {} | is_provisional: {}",
                        session_cid, err_string.as_str(), session.strong_count(), session.is_provisional());
                    // A session held for a new stream has not ended: if no stream comes, its end
                    // is reported then (`execute`).
                    if crate::proto::link::swap::hold_for(session).is_none() {
                        session.send_session_dc_signal(None, false, err_string.as_str(), None);
                    }
                }

                SessionShutdownReason::Error(NetworkError::generic(err_string))
            }
        }

        // The stream's end, told apart from the handlers still running. A clean EOF lets
        // `try_for_each_concurrent` finish only once every in-flight handler has, and the
        // keep-alive handler sleeps a whole KEEP_ALIVE_INTERVAL_MS (15 minutes) before it
        // replies. So a FIN left the session registered, and the account was refused
        // "Session Already Connected" until that sleep ran out. On Cloudflare, where a
        // WebSocket close is the only way a dropped client reaches the server, that was
        // every drop. An I/O error was never affected: it short-circuits the loop.
        let (stream_ended_tx, stream_ended_rx) = citadel_io::tokio::sync::oneshot::channel::<()>();
        let reader = async_stream::stream! {
            while let Some(packet) = reader.next().await {
                yield packet
            }
            let _ = stream_ended_tx.send(());
        };
        let stream_ended = async move {
            if stream_ended_rx.await.is_ok() {
                citadel_io::time::sleep(STREAM_END_GRACE).await;
            } else {
                std::future::pending::<()>().await;
            }
        };

        // Bound inbound concurrency. The inbound reader and the outbound writer share one task via the
        // `select!` in `load_session`; with `None` (unbounded) a saturated inbound stream keeps pulling
        // packets and never yields the task, starving the writer (ACK/WAVE_ACK flush, OUTBOUND_FLUSH_BURST
        // = 32). A finite cap makes `try_for_each_concurrent` go Pending once it's full, giving the
        // writer branch a turn. Ordering is enforced downstream by `OrderedChannel`, so a cap is safe.
        // 64 (2x the flush burst) keeps inbound parallelism while bounding writer starvation. (Tunable —
        // sweep on the bidirectional macro bench.)
        const INBOUND_CONCURRENCY_LIMIT: usize = 64;
        // Group messages are handled in arrival order (`group_lane`); everything else
        // concurrently. The turn is taken here, as the reader yields the packet, not in the
        // handler, whose first poll may come after a later packet's.
        let group_lane = crate::proto::group_lane::GroupLane::default();
        let group_lane = &group_lane;
        let res = reader
            .try_for_each_concurrent(Some(INBOUND_CONCURRENCY_LIMIT), |mut packet| {
                let deobfuscated = header_obfuscator.on_packet_received(&mut packet);
                // Counted here, in arrival order, for the C2S journal; a frame read after a
                // reattach fenced this stream is neither counted nor handled.
                let counted = link_generation
                    .filter(|_| matches!(deobfuscated, Ok(true)))
                    .and_then(|generation| this_main.link.ledger().map(|l| l.count(generation)));
                let fenced = matches!(counted, Some(None));
                let ack = counted.flatten().and_then(|counted| counted.ack);
                let turn = (matches!(deobfuscated, Ok(true))
                    && !fenced
                    && crate::proto::group_lane::is_group_broadcast(&packet[..]))
                .then(|| group_lane.take());
                async move {
                    if fenced {
                        return Ok(());
                    }
                    if let Some(received) = ack {
                        crate::proto::link::journal::ack::send(this_main, received);
                    }
                    log::trace!(
                        "RECV Raw packet (header only | is_server: {is_server}): {:?} | Len: {}",
                        &packet.as_bytes()[..HDP_HEADER_BYTE_LEN.min(packet.len())],
                        packet.len()
                    );
                    if !deobfuscated.map_err(|err| std::io::Error::other(err.into_string()))? {
                        return Ok(());
                    }
                    meter.received(&packet);

                    let session_cid: Option<u64> = session_cid.get();
                    let result = packet_processor::raw_primary_packet::process_raw_packet(
                        session_cid,
                        this_main,
                        *remote_peer,
                        *local_primary_port,
                        packet,
                        turn,
                    )
                    .await;

                    // (Formerly slept 100ms here on a terminating result to mask a teardown↔reconnect
                    // race: a peer's reconnect SYN could reach the server before the old session left its
                    // `sessions` map, and the manager rejected it as "already connected". That is now fixed
                    // properly at the source — the disconnect responder transitions to `Disconnecting`
                    // before replying FINAL (see disconnect_packet.rs), so the reconnect deterministically
                    // takes the event-driven wait-for-clean-drop path. No sleep needed.)
                    evaluate_result(result, primary_stream, kernel_tx, this_main, session_cid).await
                }
            })
            .map_err(|err| handle_session_terminating_error(this_main, err, is_server, peer));
        let res = citadel_io::tokio::select! {
            res = res => res,
            _ = stream_ended => {
                log::warn!(target: "citadel", "[DC_SIGNAL:inbound] stream ended; handlers still in flight after {STREAM_END_GRACE:?} dropped | is_server: {is_server}");
                Ok(())
            }
        };

        match res {
            Ok(ok) => Ok(ok),
            Err(err) => match err {
                SessionShutdownReason::Error(err) => Err(err),
                SessionShutdownReason::ProperShutdown => Ok(()),
            },
        }
    }

    pub(crate) fn send_to_primary_stream_closure(
        to_primary_stream: &OutboundPrimaryStreamSender,
        kernel_tx: &UnboundedSender<NodeResult<R>>,
        msg: BytesMut,
        ticket: Option<Ticket>,
        cid_opt: Option<u64>,
    ) -> Result<(), NetworkError> {
        if let Err(err) = to_primary_stream.unbounded_send(msg) {
            kernel_tx
                .unbounded_send(NodeResult::InternalServerError(InternalServerError {
                    ticket_opt: ticket,
                    cid_opt,
                    message: err.to_string(),
                }))
                .map_err(|err| NetworkError::generic(err.to_string()))?;
            Err(error!(ErrorCode::SessionPrimaryStreamClosed))
        } else {
            Ok(())
        }
    }

    #[cfg_attr(
        feature = "localhost-testing",
        tracing::instrument(level = "trace", target = "citadel", skip_all, ret, err(Debug))
    )]
    async fn execute_queue_worker(
        this_main: CitadelSession<R, T>,
        login_deadline: crate::proto::link::LoginDeadline,
    ) -> Result<(), NetworkError> {
        log::trace!(target: "citadel", "HdpSession async timer subroutine executed");

        let queue_worker = {
            //let this_interval = this_main.clone();
            let borrow = this_main;
            let (mut queue_worker, sender) = SessionQueueWorker::new(borrow.stopper_tx.get());
            inner_mut_state!(borrow.state_container)
                .queue_handle
                .set_once(sender.clone());
            borrow.queue_handle.set_once(sender);

            queue_worker.load_state_container(borrow.state_container.clone());
            let time_tracker = borrow.time_tracker;
            let time_tracker_2 = time_tracker;

            let kernel_ticket = borrow.kernel_ticket.get();
            let is_server = borrow.is_server;
            let stopped = inner!(borrow.stopper_tx).subscribe();
            let queue_handle = (*borrow.queue_handle).clone();
            // A server with a keep-alive policy checks its client every policy interval, and
            // probes one it has not heard from (`keep_alive_policy`).
            let keep_alive_policy = inner_state!(borrow.state_container).keep_alive_policy;
            let to_primary_stream = borrow.to_primary_stream.clone();
            let keep_alive_check_period = keep_alive_policy
                .map(|policy| policy.interval())
                .unwrap_or(Duration::from_millis(KEEP_ALIVE_INTERVAL_MS));
            drop(borrow);

            // now, begin loading the subroutines
            //let mut loop_idx = 0;
            let provisional_checker = Some(QueueWorkerTicket::Oneshot(
                PROVISIONAL_CHECKER,
                RESERVED_CID_IDX,
            ));
            // Ends a session still unconnected now, unless it is waiting on a security-key
            // touch (see `pq_sign_in::presence`).
            let provisional_check =
                |state_container: &mut dyn crate::inner_arg::ExpectedInnerTargetMut<
                    StateContainerInner<R>,
                >| {
                    crate::proto::pq_sign_in::presence::provisional_check(&mut **state_container)
                };
            // The deadline's clock says when, and the queue runs the check.
            login_deadline.arm(
                stopped,
                queue_handle,
                provisional_checker,
                provisional_check,
            );

            if !is_server {
                queue_worker.insert_reserved_fn(Some(QueueWorkerTicket::Periodic(DRILL_REKEY_WORKER, 0)), Duration::from_nanos(REKEY_UPDATE_FREQUENCY_STANDARD), move |state_container| {
                    let ticket = kernel_ticket;

                    if state_container.state.is_connected() {
                        let security_level = state_container.session_security_settings.as_ref().map(|r| r.security_level).unwrap();

                        let p2p_sessions = state_container.active_virtual_connections.iter().filter_map(|vconn| {
                            if vconn.1.endpoint_container.as_ref()?.ratchet_manager.local_is_initiator() && vconn.1.is_active.load(Ordering::SeqCst) && vconn.1.last_delivered_message_timestamp.get().map(|r| r.elapsed() > Duration::from_millis(15000)).unwrap_or(true) {
                                Some(vconn.1.connection_type)
                            } else {
                                None
                            }
                        }).collect::<Vec<VirtualTargetType>>();

                        let virtual_target = VirtualTargetType::LocalGroupServer { session_cid: C2S_IDENTITY_CID };
                        if state_container.initiate_rekey(virtual_target, Some(ticket)).is_ok() {
                            // now, call for each p2p session
                            for vconn in p2p_sessions {
                                if let Err(err) = state_container.initiate_rekey(vconn, None) {
                                    log::warn!(target: "citadel", "Unable to initiate entropy_bank update for {vconn:?}: {err:?}");
                                }
                            }

                            QueueWorkerResult::AdjustPeriodicity(calculate_update_frequency(security_level.value(), &state_container.transfer_stats))
                        } else {
                            log::warn!(target: "citadel", "initiate_entropy_bank_update subroutine signalled failure");
                            QueueWorkerResult::EndSession
                        }
                    } else {
                        QueueWorkerResult::Incomplete
                    }
                });
            }

            queue_worker.insert_reserved_fn(Some(QueueWorkerTicket::Periodic(KEEP_ALIVE_CHECKER, 0)), keep_alive_check_period, move |state_container| {
                let timestamp = time_tracker_2.get_global_time_ns();
                if state_container.state.is_connected() {
                    if state_container.link_held {
                        QueueWorkerResult::Incomplete
                    } else if let (Some(policy), Some(to_primary_stream)) = (keep_alive_policy, to_primary_stream.as_ref()) {
                        if state_container.check_client_liveness(policy, to_primary_stream, timestamp) {
                            QueueWorkerResult::Incomplete
                        } else {
                            log::warn!(target: "citadel", "The client has not been heard from within the server's keep-alive timeout ({:?}); ending its session", policy.timeout());
                            QueueWorkerResult::EndSession
                        }
                    } else if state_container.keep_alive_timeout_ns != 0 {
                        if state_container.keep_alive_subsystem_timed_out(timestamp) && state_container.meta_expiry_state.expired() {
                            log::error!(target: "citadel", "The keep alive subsystem has timed out. Executing shutdown phase (skipping proper disconnect)");
                            QueueWorkerResult::EndSession
                        } else {
                            QueueWorkerResult::Incomplete
                        }
                    } else {
                        log::error!(target: "citadel", "Keep alive subsystem will not be used for this session as requested");
                        QueueWorkerResult::Complete
                    }
                } else {
                    // keep it running, as we may be in provisional mode
                    QueueWorkerResult::Incomplete
                }
            });

            queue_worker.insert_reserved_fn(
                Some(QueueWorkerTicket::Periodic(FIREWALL_KEEP_ALIVE, 0)),
                FIREWALL_KEEP_ALIVE_UDP,
                move |state_container| {
                    if state_container.state.is_connected() {
                        if state_container.udp_mode == UdpMode::Disabled {
                            //log::trace!(target: "citadel", "TCP only mode detected. Removing FIREWALL_KEEP_ALIVE subroutine");
                            return QueueWorkerResult::Complete;
                        }

                        if let Some(tx) = state_container.udp_primary_outbound_tx.as_ref() {
                            if !tx.needs_manual_ka {
                                return QueueWorkerResult::Complete;
                            }

                            let _ = tx.send_keep_alive();
                        }
                    }

                    QueueWorkerResult::Incomplete
                },
            );

            queue_worker
        };

        queue_worker.await
    }

    pub fn revfs_pull(
        &self,
        ticket: Ticket,
        v_conn: VirtualConnectionType,
        virtual_path: PathBuf,
        delete_on_pull: bool,
        security_level: SecurityLevel,
    ) -> Result<(), NetworkError> {
        self.ensure_connected(&ticket)?;
        let state_container = inner_state!(self.state_container);
        let ts = self.time_tracker.get_global_time_ns();

        match v_conn {
            VirtualConnectionType::LocalGroupServer {
                session_cid: _session_cid,
            } => {
                let ratchet_manager = &state_container
                    .get_endpoint_container(C2S_IDENTITY_CID)?
                    .ratchet_manager;

                let latest_hr = ratchet_manager.get_ratchet(None).unwrap();
                let packet = packet_crafter::file::craft_revfs_pull(
                    &latest_hr,
                    security_level,
                    ticket,
                    ts,
                    C2S_IDENTITY_CID,
                    virtual_path,
                    delete_on_pull,
                )?;
                self.send_to_primary_stream(Some(ticket), packet)
            }
            VirtualConnectionType::LocalGroupPeer {
                session_cid: _,
                peer_cid: target_cid,
            } => {
                let endpoint_container = state_container.get_endpoint_container(target_cid)?;
                let latest_hr = endpoint_container
                    .ratchet_manager
                    .get_ratchet(None)
                    .unwrap();
                let packet = packet_crafter::file::craft_revfs_pull(
                    &latest_hr,
                    security_level,
                    ticket,
                    ts,
                    target_cid,
                    virtual_path,
                    delete_on_pull,
                )?;
                let primary_stream = endpoint_container
                    .get_direct_p2p_primary_stream()
                    .unwrap_or_else(|| self.to_primary_stream.as_ref().unwrap());
                primary_stream
                    .unbounded_send(packet)
                    .map_err(|err| NetworkError::generic(err.to_string()))
            }

            ty => Err(error!(ErrorCode::RevfsUnsupportedConnectionType, Dbg(ty))),
        }
    }

    pub fn revfs_delete(
        &self,
        ticket: Ticket,
        v_conn: VirtualConnectionType,
        virtual_path: PathBuf,
        security_level: SecurityLevel,
    ) -> Result<(), NetworkError> {
        self.ensure_connected(&ticket)?;

        let mut state_container = inner_mut_state!(self.state_container);
        let ts = self.time_tracker.get_global_time_ns();

        match v_conn {
            VirtualConnectionType::LocalGroupServer {
                session_cid: _session_cid,
            } => {
                let ratchet_manager = &state_container
                    .get_endpoint_container(C2S_IDENTITY_CID)?
                    .ratchet_manager;

                let latest_hr = ratchet_manager.get_ratchet(None).unwrap();
                let packet = packet_crafter::file::craft_revfs_delete(
                    &latest_hr,
                    security_level,
                    ticket,
                    ts,
                    C2S_IDENTITY_CID,
                    virtual_path,
                )?;
                self.send_to_primary_stream(Some(ticket), packet)
            }
            VirtualConnectionType::LocalGroupPeer {
                session_cid: _,
                peer_cid: target_cid,
            } => {
                let endpoint_container = state_container.get_endpoint_container_mut(target_cid)?;
                let latest_hr = endpoint_container
                    .ratchet_manager
                    .get_ratchet(None)
                    .unwrap();
                let packet = packet_crafter::file::craft_revfs_delete(
                    &latest_hr,
                    security_level,
                    ticket,
                    ts,
                    target_cid,
                    virtual_path,
                )?;
                let primary_stream = endpoint_container
                    .get_direct_p2p_primary_stream()
                    .unwrap_or_else(|| self.to_primary_stream.as_ref().unwrap());
                primary_stream
                    .unbounded_send(packet)
                    .map_err(|err| NetworkError::generic(err.to_string()))
            }

            ty => Err(error!(ErrorCode::RevfsUnsupportedConnectionType, Dbg(ty))),
        }
    }

    fn ensure_connected(&self, ticket: &Ticket) -> Result<(), NetworkError> {
        if !self.state.is_connected() {
            Err(error!(ErrorCode::SessionRequestNotConnected, *ticket))
        } else {
            Ok(())
        }
    }

    /// Similar to process_outbound_packet, but optimized to handle files
    /// The `local_encryption_level` refers to the security applied to the file that already exists,
    /// note, the desired applied encryption level. The desired applied encryption level is inside the
    /// `transfer_type` parameter
    // TODO: Reduce cognitive complexity
    #[allow(clippy::too_many_arguments)]
    pub fn process_outbound_file(
        &self,
        ticket: Ticket,
        max_group_size: Option<usize>,
        source: Box<dyn ObjectSource>,
        virtual_target: VirtualTargetType,
        security_level: SecurityLevel,
        transfer_type: TransferType,
        local_encryption_level: Option<SecurityLevel>,
        virtual_object_metadata: Option<VirtualObjectMetadata>,
        post_close_hook: impl FnOnce() + Send + 'static,
    ) -> Result<(), NetworkError> {
        // A source with no path (an object a backend holds, or bytes in memory) has nothing on
        // disk to validate; it reports its own length when read.
        let max_group_size = source.required_group_size().or(max_group_size);
        let created = match source.path() {
            Some(source_path) => {
                T::open_and_validate_for_transfer(&source_path, virtual_object_metadata.as_ref())?
                    .created
            }
            None => None,
        };

        {
            let this = self;

            self.ensure_connected(&ticket)?;

            let file_name = source
                .get_source_name()
                .map_err(|err| NetworkError::msg(err.into_string()))?;

            let time_tracker = this.time_tracker;
            let timestamp = this.time_tracker.get_global_time_ns();
            let (group_sender, group_sender_rx) = channel(5);
            let mut group_sender_rx =
                citadel_io::tokio_stream::wrappers::ReceiverStream::new(group_sender_rx);
            let (stop_tx, stop_rx) = citadel_io::tokio::sync::oneshot::channel();
            // the above are the same for all vtarget types. Now, we need to get the proper entropy_bank and pqc

            let mut state_container = inner_mut_state!(this.state_container);

            log::trace!(target: "citadel", "Transmit file name: {}", file_name);
            // the key cid must be differentiated from the target cid because the target_cid needs to be zero if
            // there is no proxying. the key cid cannot be zero; if client -> server, key uses implicated cid
            let (
                to_primary_stream,
                file_header,
                object_id,
                target_cid,
                key_cid,
                groups_needed,
                metadata,
            ) = match virtual_target {
                VirtualTargetType::LocalGroupServer { session_cid } => {
                    // if we are sending this just to the HyperLAN server (in the case of file uploads),
                    // then, we use this session's pqc, the cnac's latest entropy_bank, and 0 for target_cid
                    if !*self.file_transfer_compatible {
                        return Err(error!(ErrorCode::FileTransferSessionDisabled));
                    }

                    let crypt_container = state_container
                        .get_endpoint_container(C2S_IDENTITY_CID)?
                        .ratchet_manager
                        .session_crypto_state();
                    let object_id = virtual_object_metadata
                        .as_ref()
                        .map(|r| r.object_id)
                        .unwrap_or_else(|| crypt_container.get_next_object_id());
                    let group_id_start = crypt_container.get_and_increment_group_file_transfer();
                    let latest_hr = crypt_container.get_ratchet(None).unwrap();
                    let wave_binding = state_container
                        .get_endpoint_container(C2S_IDENTITY_CID)?
                        .wave_binding;
                    let revfs_key =
                        state_container.revfs_key_for_transfer(&transfer_type, session_cid)?;

                    let to_primary_stream = this.to_primary_stream.clone().unwrap();
                    let target_cid = 0;
                    let (file_size, groups_needed, _max_bytes_per_group) = scramble_encrypt_source(
                        source,
                        max_group_size,
                        object_id,
                        group_sender,
                        stop_rx,
                        security_level,
                        latest_hr.clone(),
                        revfs_key,
                        HDP_HEADER_BYTE_LEN,
                        target_cid,
                        group_id_start,
                        transfer_type.clone(),
                        wave_binding,
                        packet_crafter::group::craft_wave_payload_packet_into,
                    )
                    .map_err(|err| NetworkError::generic(err.to_string()))?;

                    let date_created = created.unwrap_or_else(SystemTime::now);

                    let file_metadata = VirtualObjectMetadata {
                        object_id,
                        name: file_name,
                        date_created: chrono::DateTime::from_timestamp(
                            date_created.duration_since(UNIX_EPOCH).unwrap().as_secs() as i64,
                            0,
                        )
                        .expect("Invalid timestamp")
                        .to_rfc2822(),
                        author: session_cid.to_string(),
                        plaintext_length: file_size,
                        group_count: groups_needed,
                        cid: session_cid,
                        transfer_type,
                    };

                    // if 1 group, we don't need to reserve any more group IDs. If 2, then we reserve just one. 3, then 2
                    let amt_to_reserve = groups_needed.saturating_sub(1);
                    crypt_container
                        .incrementing_group_id_file_transfer
                        .fetch_add(amt_to_reserve as _, Ordering::Relaxed);
                    let file_header = packet_crafter::file::craft_file_header_packet(
                        &latest_hr,
                        group_id_start,
                        ticket,
                        security_level,
                        virtual_target,
                        file_metadata.clone(),
                        timestamp,
                        local_encryption_level,
                    )?;
                    (
                        to_primary_stream,
                        file_header,
                        object_id,
                        target_cid,
                        session_cid,
                        groups_needed,
                        file_metadata,
                    )
                }

                VirtualConnectionType::LocalGroupPeer {
                    session_cid,
                    peer_cid: target_cid,
                } => {
                    log::trace!(target: "citadel", "Sending HyperLAN peer ({session_cid}) <-> HyperLAN Peer ({target_cid})");
                    // A RE-VFS object is sealed under this account's own key, which the peer
                    // storing it never holds.
                    let revfs_key =
                        state_container.revfs_key_for_transfer(&transfer_type, session_cid)?;

                    let endpoint_container = state_container.get_endpoint_container(target_cid)?;

                    endpoint_container
                        .p2p_path
                        .check(citadel_types::proto::PathClass::File)?;
                    if !endpoint_container.file_transfer_compatible {
                        return Err(error!(ErrorCode::FileTransferP2pDisabled));
                    }

                    let object_id = virtual_object_metadata
                        .as_ref()
                        .map(|r| r.object_id)
                        .unwrap_or_else(|| {
                            endpoint_container
                                .ratchet_manager
                                .session_crypto_state()
                                .get_next_object_id()
                        });
                    // reserve group ids
                    let start_group_id = endpoint_container
                        .ratchet_manager
                        .session_crypto_state()
                        .get_and_increment_group_id();

                    let latest_usable_ratchet = endpoint_container
                        .ratchet_manager
                        .get_ratchet(None)
                        .unwrap();

                    let preferred_primary_stream = state_container
                        .get_preferred_stream(target_cid)
                        .ok_or_else(|| error!(ErrorCode::SessionConnectionUnavailable))?
                        .clone();

                    let (file_size, groups_needed, _max_bytes_per_group) = scramble_encrypt_source(
                        source,
                        max_group_size,
                        object_id,
                        group_sender,
                        stop_rx,
                        security_level,
                        latest_usable_ratchet.clone(),
                        revfs_key,
                        HDP_HEADER_BYTE_LEN,
                        target_cid,
                        start_group_id,
                        transfer_type.clone(),
                        endpoint_container.wave_binding,
                        packet_crafter::group::craft_wave_payload_packet_into,
                    )
                    .map_err(|err| NetworkError::generic(err.to_string()))?;

                    let date_created = created.unwrap_or_else(SystemTime::now);

                    let file_metadata = VirtualObjectMetadata {
                        object_id,
                        name: file_name,
                        date_created: chrono::DateTime::from_timestamp(
                            date_created.duration_since(UNIX_EPOCH).unwrap().as_secs() as i64,
                            0,
                        )
                        .expect("Invalid timestamp")
                        .to_rfc2822(),
                        author: session_cid.to_string(),
                        plaintext_length: file_size,
                        group_count: groups_needed,
                        cid: session_cid,
                        transfer_type,
                    };

                    let file_header = packet_crafter::file::craft_file_header_packet(
                        &latest_usable_ratchet,
                        start_group_id,
                        ticket,
                        security_level,
                        virtual_target,
                        file_metadata.clone(),
                        timestamp,
                        local_encryption_level,
                    )?;

                    // if 1 group, we don't need to reserve any more group IDs. If 2, then we reserve just one. 3, then 2
                    let amt_to_reserve = groups_needed.saturating_sub(1);
                    endpoint_container
                        .ratchet_manager
                        .session_crypto_state()
                        .incrementing_group_id_file_transfer
                        .fetch_add(amt_to_reserve as _, Ordering::Relaxed);

                    (
                        preferred_primary_stream,
                        file_header,
                        object_id,
                        target_cid,
                        target_cid,
                        groups_needed,
                        file_metadata,
                    )
                }

                _ => {
                    log::error!(target: "citadel", "HyperWAN functionality not yet implemented");
                    return Err(error!(ErrorCode::SessionHyperWanNotImplemented));
                }
            };

            // now that the async cryptscrambler tasks have been spawned on the threadpool, we need to also
            // spawn tasks that read the [GroupSenders] from there. We also need to store an [OutboundFileMetadataTransmitter]
            // to store the stopper. After spawning them, the rest is under control. Note: for the async task that spawns here
            // should be given a Rc<RefCell<StateContainer>>. Finally, since two vpeers may send to the source we are sending
            // to, the GROUP HEADER ACK needs to return the group start idx. It is expected the adjacent node reserve enough groups
            // on its end to take into account

            // create the outbound file container
            let kernel_tx = state_container.kernel_tx.clone();
            let (next_gs_alerter, next_gs_alerter_rx) = unbounded();
            let mut next_gs_alerter_rx =
                citadel_io::tokio_stream::wrappers::UnboundedReceiverStream::new(
                    next_gs_alerter_rx,
                );
            let (start, start_rx) = citadel_io::tokio::sync::oneshot::channel();
            let outbound_file_transfer_container = OutboundFileTransfer {
                stop_tx: Some(stop_tx),
                metadata,
                ticket,
                target_cid,
                next_gs_alerter,
                start: Some(start),
            };
            let file_key = FileKey::new(object_id);
            let _ = state_container
                .outbound_files
                .insert(file_key, outbound_file_transfer_container);
            // The FILE_HEADER goes out once the record its answer looks up is registered. The
            // answer needs the write lock held here, so this order is not what makes it safe
            // today; it keeps the send after the registration should that lock ever narrow.
            if to_primary_stream.unbounded_send(file_header).is_err() {
                if let Some(mut transfer) = state_container.outbound_files.remove(&file_key) {
                    transfer.halt();
                }
                return Err(error!(ErrorCode::SessionPrimaryStreamDisconnected));
            }
            // spawn the task that takes GroupSenders from the threadpool cryptscrambler
            drop(state_container);

            // The task holds the session weakly and no alerter of its own: the alerters live in
            // the transfer's records, so ending the transfer (or the session) ends this task.
            let weak_session = self.as_weak();
            let mut session_ended = inner!(self.stopper_tx).subscribe();
            let session_cid = self.session_cid.get();
            let future = async move {
                // this future will resolve when the sender drops in the file_crypt_scrambler
                match start_rx.await {
                    Ok(false) => {
                        log::warn!(target: "citadel", "start_rx signalled to NOT begin streaming process. Ending async subroutine");
                        return;
                    }
                    Err(err) => {
                        log::error!(target: "citadel", "start_rx error occurred: {err:?}");
                        return;
                    }

                    _ => {}
                }

                log::trace!(target: "citadel", "Outbound file transfer async subroutine signalled to begin!");

                // TODO: planning/overhaul of file transmission process
                // By now, the file container has been created remotely and locally
                // We have been signalled to begin polling the group sender
                // NOTE: polling the group_sender_rx (eventually) stops polling the
                // async crypt scrambler. Up to 5 groups can be enqueued before stopping
                // Once 5 groups have enqueued, the only way to continue is if the receiving
                // end tells us it finished that group, and, we poll the next() group sender below.
                //

                let mut relative_group_id = 0;
                // while waiting, we likely have a set of GroupSenders to process
                while let Some(sender) = group_sender_rx.next().await {
                    match sender {
                        Ok(sender) => {
                            let Some(sess) = CitadelSession::upgrade_weak(&weak_session) else {
                                return;
                            };
                            let (key, group_header) = {
                                // construct the OutboundTransmitters
                                if !sess.state.is_connected() {
                                    log::warn!(target: "citadel", "Since transmitting the file, the session ended");
                                    return;
                                }

                                // Read lock: registering the transmitter is a DashMap insert (`&self`)
                                // and the endpoint/ratchet lookup is read-only, so concurrent sends
                                // don't serialize on the coarse write lock.
                                let state_container = inner_state!(sess.state_container);
                                let Some(next_gs_alerter) = state_container
                                    .outbound_files
                                    .get(&file_key)
                                    .map(|transfer| transfer.next_gs_alerter.clone())
                                else {
                                    log::warn!(target: "citadel", "Outbound transfer {file_key:?} ended before group {relative_group_id} was sent");
                                    return;
                                };
                                let latest_proper_ratchet = match state_container
                                    .get_endpoint_container(virtual_target.get_target_cid())
                                {
                                    Ok(r) => r.ratchet_manager.get_ratchet(None),
                                    Err(err) => {
                                        log::error!(target: "citadel", "Unable to get endpoint container: {err}");
                                        return;
                                    }
                                };

                                let Some(ratchet) = latest_proper_ratchet else {
                                    log::error!(target: "citadel", "Unable to unwrap Ratchet for {virtual_target}");
                                    return;
                                };

                                let mut transmitter = ObjectTransmitter::new_from_group_sender(
                                    to_primary_stream.clone(),
                                    sender,
                                    ratchet.clone(),
                                    object_id,
                                    ticket,
                                    security_level,
                                    time_tracker,
                                );
                                // group_id is unique per session
                                let group_id = transmitter.group_id;

                                // The header is crafted here and sent below, once the transmitter it
                                // answers to is registered. The tails get sent automatically.
                                let group_header = match sess.try_action(Some(ticket), || {
                                    transmitter.generate_group_header(virtual_target)
                                }) {
                                    Ok(group_header) => group_header,
                                    Err(err) => {
                                        log::error!(target: "citadel", "Unable to craft the header of group {group_id}: {err}");
                                        return;
                                    }
                                };
                                let group_byte_len = transmitter.get_total_plaintext_bytes();

                                let outbound_container = OutboundTransmitterContainer::new(
                                    Some(next_gs_alerter),
                                    transmitter,
                                    group_byte_len,
                                    groups_needed,
                                    relative_group_id,
                                    ticket,
                                );
                                relative_group_id += 1;
                                // The payload packets won't be sent until a GROUP_HEADER_ACK is received
                                // the key is the target_cid coupled with the group id
                                let key = GroupKey::new(key_cid, group_id, object_id);

                                assert!(state_container
                                    .outbound_transmitters
                                    .insert(key, outbound_container)
                                    .is_none());
                                // We can't just add the outbound container. We need to wait til we get the signal to. When the > 50% WAVE_ACKs
                                // are received, the OutboundFileContainer (which should have a group_notifier) should send a signal which we await for
                                // here. Also: DROP `sess`!
                                std::mem::drop(state_container);
                                //sess.transfer_stats += TransferStats::new(timestamp, group_byte_len as isize);
                                (key, group_header)
                            };

                            // Sent only now that its transmitter is registered. The header's answer
                            // is handled under the read lock, as the registration above is, so
                            // nothing but this order makes the answer find its transmitter.
                            log::trace!(target: "citadel", "Sending GROUP HEADER through primary stream for {key:?}");
                            if let Err(err) = sess.try_action(Some(ticket), || {
                                to_primary_stream
                                    .unbounded_send(group_header)
                                    .map_err(|err| {
                                        error!(
                                            ErrorCode::GroupHeaderTransmitFailed,
                                            format!("{err:?}")
                                        )
                                    })
                            }) {
                                log::error!(target: "citadel", "Unable to send through primary stream: {err}");
                                let _ = inner_state!(sess.state_container)
                                    .outbound_transmitters
                                    .remove(&key);
                                return;
                            }
                            #[cfg(feature = "localhost-testing")]
                            crate::test_hooks::group_header_sent(key_cid).await;

                            // Fails the transfer, by code, once the group's header goes unanswered
                            // or the group falls silent (see `outbound_group_expiry`).
                            sess.queue_handle.insert_ordinary(
                                target_cid,
                                FILE_GROUP_CHECK_PERIOD,
                                move |state_container| {
                                    state_container.check_outbound_group(
                                        key,
                                        file_key,
                                        ticket,
                                        session_cid,
                                    )
                                },
                            );

                            // When a wave ACK in the previous group comes, if the group is 50% or more done, the group_sender_rx will
                            // received a signal here
                            drop(sess);

                            if (next_gs_alerter_rx.next().await).is_none() {
                                log::warn!(target: "citadel", "next_gs_alerter: steam ended");
                                return;
                            }
                        }

                        Err(err) => {
                            let _ =
                                kernel_tx
                                    .clone()
                                    .unbounded_send(NodeResult::InternalServerError(
                                        InternalServerError {
                                            ticket_opt: Some(ticket),
                                            cid_opt: session_cid,
                                            message: err.to_string(),
                                        },
                                    ));
                        }
                    }
                }

                // we finished pulling. Now, execute the hook if present
                post_close_hook();
            };

            spawn!(async move {
                citadel_io::tokio::select! {
                    _ = future => {}
                    _ = session_ended.recv() => {
                        log::trace!(target: "citadel", "Outbound transfer {file_key:?} ended with its session");
                    }
                }
            });

            Ok(())
        }
    }

    // TODO: Make a generic version to allow requests the ability to bypass the session manager
    pub(crate) fn spawn_message_sender_function(
        this: CitadelSession<R, T>,
        virtual_connection_type: VirtualConnectionType,
        mut rx_session_requests: crate::proto::outbound_sender::Receiver<SessionRequest>,
    ) {
        let task = async move {
            let this = &this;
            let mut stopper_rx = inner!(this.stopper_tx).subscribe();
            let to_kernel_tx = &this.kernel_tx.clone();

            // Helper to extract the ticket and payload from a ratchet message, if present
            fn extract_ticket_and_payload(
                ratchet_message: &RatchetMessage<MessengerLayerOrderedMessage<UserMessage>>,
            ) -> Option<(Ticket, SecBuffer)> {
                match ratchet_message {
                    RatchetMessage::JustMessage(MessengerLayerOrderedMessage {
                        message: UserMessage { ticket, packet, .. },
                        ..
                    }) => Some((*ticket, packet.clone())),
                    _ => None,
                }
            }

            // Send a rejection for any pending user messages
            fn reject_pending_message<R: Ratchet>(
                kernel_tx: &crate::proto::outbound_sender::UnboundedSender<NodeResult<R>>,
                ticket: Ticket,
                payload: Option<&SecBuffer>,
            ) {
                let _ = kernel_tx.unbounded_send(NodeResult::OutboundRequestRejected(
                    crate::proto::node_result::OutboundRequestRejected {
                        ticket,
                        message_opt: payload.map(|p| p.as_ref().to_vec()),
                    },
                ));
            }

            // Note: based on the virtual connection type, we must dynamically determine the preferred_primary_stream
            // to forward these to.
            fn send_ratchet_message<R: Ratchet, T: PlatformOps>(
                session: &CitadelSession<R, T>,
                state_container: &StateContainerInner<R>,
                ratchet_message: RatchetMessage<MessengerLayerOrderedMessage<UserMessage>>,
                v_conn: VirtualConnectionType,
            ) -> Result<(), (NetworkError, Option<Ticket>, Option<SecBuffer>)> {
                // The payload is handed back on a refusal by moving it out of the message we
                // still own, never by copying it up front: a copy per message, kept only for the
                // rare refusal, was the price of every send.
                fn refuse(
                    err: NetworkError,
                    ratchet_message: RatchetMessage<MessengerLayerOrderedMessage<UserMessage>>,
                ) -> (NetworkError, Option<Ticket>, Option<SecBuffer>) {
                    match ratchet_message {
                        RatchetMessage::JustMessage(MessengerLayerOrderedMessage {
                            message: UserMessage { ticket, packet, .. },
                            ..
                        }) => (err, Some(ticket), Some(packet)),
                        _other => (err, None, None),
                    }
                }

                let (attributed_ticket, ticket, security_level) = match &ratchet_message {
                    RatchetMessage::JustMessage(MessengerLayerOrderedMessage {
                        message:
                            UserMessage {
                                ticket,
                                security_level,
                                ..
                            },
                        ..
                    }) => (Some(*ticket), *ticket, *security_level),
                    // A user message riding a rekey is sealed at its own level, as it would be
                    // alone: the receiver's level floor (§5.3 C5) applies to it as well.
                    RatchetMessage::AliceToBob {
                        attached_payload:
                            Some(MessengerLayerOrderedMessage {
                                message: UserMessage { security_level, .. },
                                ..
                            }),
                        ..
                    } => (None, Ticket::default(), *security_level),
                    _other => (None, Ticket::default(), SecurityLevel::default()),
                };

                let preferred_stream = if let Some(stream) =
                    state_container.get_preferred_stream(v_conn.get_target_cid())
                {
                    stream
                } else {
                    return Err(refuse(
                        error!(ErrorCode::SessionConnectionUnavailable),
                        ratchet_message,
                    ));
                };
                let endpoint_container = if let Some(ep) =
                    state_container.get_virtual_connection_crypto(v_conn.get_target_cid())
                {
                    ep
                } else {
                    return Err(refuse(
                        error!(ErrorCode::SessionVconnCryptoMissing),
                        ratchet_message,
                    ));
                };

                let ratchet = match endpoint_container.get_ratchet(None) {
                    Some(r) => r,
                    None => {
                        log::error!(target: "citadel", "Ratchet missing for v_conn {:?}. latest_usable_version={} but toolset does not contain that version; dropping send, shutting down session if C2S, and notifying kernel", v_conn, endpoint_container.latest_usable_version());
                        // If this is a C2S virtual connection, shut down the primary session to prevent further interaction
                        if matches!(v_conn, VirtualConnectionType::LocalGroupServer { .. }) {
                            session.shutdown();
                        }
                        return Err(refuse(
                            error!(ErrorCode::SessionRatchetMissingForEndpoint),
                            ratchet_message,
                        ));
                    }
                };
                // A closed stream refuses the message while it is still whole; past this point
                // it is consumed by the crafter, and only a close racing the send loses it.
                if preferred_stream.is_closed() {
                    return Err(refuse(
                        error!(ErrorCode::GroupHeaderTransmitFailed, "the stream is closed"),
                        ratchet_message,
                    ));
                }

                let negotiated = state_container
                    .get_endpoint_container(v_conn.get_target_cid())
                    .is_ok_and(|endpoint| endpoint.ratchet_manager.latest_epoch().is_some());
                let security_level = crate::proto::peer::negotiation::floor::seal_level(
                    security_level,
                    ratchet.message_ratchet_count(),
                    negotiated,
                );
                let object_id = endpoint_container.get_next_object_id();
                let group_id = endpoint_container.get_and_increment_group_id();
                let time_tracker = state_container.time_tracker;

                // TODO: micro-optimize this unnecessary cloning
                ObjectTransmitter::transmit_message(
                    preferred_stream.clone(),
                    object_id,
                    ratchet,
                    ratchet_message,
                    security_level,
                    group_id,
                    ticket,
                    time_tracker,
                    v_conn,
                    state_container.direct_journal_for(v_conn.get_target_cid()),
                )
                .map_err(|err| (err, attributed_ticket, None))?;

                Ok(())
            }

            // Drive both the stopper and the receiver in a single select loop to ensure
            // we can drain any pending requests on shutdown.
            loop {
                citadel_io::tokio::select! {
                    // Stopper fired: drain any remaining queued messages and notify kernel of rejections
                    res = stopper_rx.recv() => {
                        if res.is_ok() {
                            // Closed first, so nothing lands after the drain and goes unanswered:
                            // a later send fails, and its channel reports it undelivered.
                            rx_session_requests.close();
                            // No answer will come now: a sender waiting for a place is refused.
                            this.group_send_window.close();
                            while let Some(request) = crate::proto::outbound_sender::next_after_close(&mut rx_session_requests).await {
                                match request {
                                    SessionRequest::SendMessage(rm) => {
                                        if let Some((ticket, payload)) = extract_ticket_and_payload(&rm) {
                                            reject_pending_message(to_kernel_tx, ticket, Some(&payload));
                                        }
                                    }
                                    SessionRequest::Group(Group {
                                        broadcast: GroupBroadcast::Message { key, id, .. },
                                        ..
                                    }) => inner_state!(this.state_container).report_group_message_not_delivered(key, id, citadel_types::proto::NotRelayed::SessionEnded),
                                    SessionRequest::Group(_) => {}
                                }
                            }
                        }
                        break Ok::<(), NetworkError>(());
                    }

                    maybe_request = rx_session_requests.recv() => {
                        match maybe_request {
                            Some(request) => {
                                match request {
                                    SessionRequest::SendMessage(other) => {
                                        // Read guard on the hot messaging path (unchanged behaviour).
                                        let state_container = inner_state!(this.state_container);
                                        if let Err((err, ticket_opt, payload_opt)) = send_ratchet_message(
                                            this,
                                            &state_container,
                                            other,
                                            virtual_connection_type,
                                        ) {
                                            if let Some(ticket) = ticket_opt {
                                                reject_pending_message(to_kernel_tx, ticket, payload_opt.as_ref());
                                            }

                                            to_kernel_tx
                                                .unbounded_send(NodeResult::InternalServerError(InternalServerError {
                                                    ticket_opt,
                                                    cid_opt: this.session_cid.get(),
                                                    message: err.into_string(),
                                                }))
                                                .map_err(|err| NetworkError::generic(err.to_string()))?;
                                        }
                                    }

                                    SessionRequest::Group(Group { ticket, broadcast, credit }) => {
                                        // Write guard only here: the outbound group-`Message` path
                                        // advances the CGKA send generation (`&mut self`).
                                        let mut state_container = inner_mut_state!(this.state_container);
                                        if let Err(err) = state_container.process_outbound_broadcast_command(ticket, &broadcast, credit) {
                                            to_kernel_tx
                                                .unbounded_send(NodeResult::InternalServerError(InternalServerError {
                                                    ticket_opt: Some(ticket),
                                                    cid_opt: this.session_cid.get(),
                                                    message: err.into_string(),
                                                }))
                                                .map_err(|err| NetworkError::generic(err.to_string()))?;
                                        }
                                    }
                                }
                            }
                            None => {
                                // Sender dropped; nothing more to process
                                break Ok(());
                            }
                        }
                    }
                }
            }
        };

        spawn!(task);
    }

    #[allow(unused_results)]
    pub(crate) async fn dispatch_peer_command(
        &self,
        ticket: Ticket,
        peer_command: PeerSignal,
        security_level: SecurityLevel,
    ) -> Result<(), NetworkError> {
        log::trace!(target: "citadel", "Dispatching peer command {peer_command:?} ...");
        let this = self;
        let state = this.state.get();

        if state != SessionState::Connected {
            log::warn!(target: "citadel", "Session is not connected (s={state:?}); failing fast for peer command {peer_command:?}");
            return Err(error!(ErrorCode::SessionNotConnected));
        }

        let timestamp = this.time_tracker.get_global_time_ns();

        let mut state_container = inner_mut_state!(this.state_container);

        // TODO: send errors if any commands have Some() responses
        if let Some(to_primary_stream) = this.to_primary_stream.as_ref() {
            let signal_processed = match peer_command {
                PeerSignal::Disconnect {
                    peer_conn_type: v_conn,
                    disconnect_response: resp,
                    disconnect_token,
                    reason,
                } => {
                    let target = v_conn.get_original_target_cid();

                    if state_container.is_stale_disconnect(target, disconnect_token.as_ref()) {
                        log::trace!(target: "citadel", "Rejecting stale P2P Disconnect signal for peer {target}: {disconnect_token:?} is not the live connection");
                        return Ok(());
                    }

                    if !state_container
                        .active_virtual_connections
                        .contains_key(&target)
                    {
                        return self
                            .send_to_kernel(NodeResult::PeerEvent(PeerEvent {
                                event: PeerSignal::Disconnect {
                                    peer_conn_type: v_conn,
                                    disconnect_response: Some(PeerResponse::Disconnected(
                                        "Peer session already disconnected".to_string(),
                                    )),
                                    disconnect_token,
                                    reason,
                                },
                                ticket,
                                session_cid: self
                                    .session_cid
                                    .get()
                                    .ok_or_else(|| error!(ErrorCode::SessionImplicatedCidNotSet))?,
                            }))
                            .map_err(|err| NetworkError::generic(err.to_string()));
                    }

                    // A disconnect the application asked for (`PeerRemote::disconnect`) names no
                    // connection: it ends the one this session has now, and says so, so the
                    // peer can tell it from a connection that has since replaced it.
                    let disconnect_token = disconnect_token.or_else(|| {
                        let vconn = state_container.active_virtual_connections.get(&target)?;
                        Some(DisconnectToken {
                            cid: self.session_cid.get()?,
                            connection_id: vconn.p2p_connection_id,
                        })
                    });

                    PeerSignal::Disconnect {
                        peer_conn_type: v_conn,
                        disconnect_response: resp,
                        disconnect_token,
                        reason,
                    }
                }
                PeerSignal::DisconnectUDP {
                    peer_conn_type,
                    disconnect_token,
                } => {
                    let target = peer_conn_type.get_original_target_cid();

                    if state_container.is_stale_disconnect(target, disconnect_token.as_ref()) {
                        log::trace!(target: "citadel", "Rejecting stale P2P DisconnectUDP signal for peer {target}: {disconnect_token:?} is not the live connection");
                        return Ok(());
                    }

                    // disconnect UDP locally
                    log::trace!(target: "citadel", "Closing UDP subsystem locally ...");
                    state_container.remove_udp_channel(target);
                    PeerSignal::DisconnectUDP {
                        peer_conn_type,
                        disconnect_token,
                    }
                }

                PeerSignal::PostConnect {
                    peer_conn_type,
                    ticket_opt,
                    invitee_response,
                    session_security_settings,
                    udp_mode,
                    session_password: _,
                } if matches!(invitee_response, Some(PeerResponse::Decline)) => {
                    // A refusal is not a dial. It used to fall into the arm below and be
                    // recorded as an outgoing attempt -- an entry only a created channel
                    // consumes, and a refusal creates none. The entry then outlived the
                    // refusal indefinitely, and the client-side simultaneous-connect rule
                    // in peer_cmd_packet.rs reads exactly that entry: when the refused
                    // peer dialled again, the LOWER-CID side took the leftover for "we
                    // are both dialling" and auto-accepted at protocol level, without
                    // forwarding the request to its kernel. One decline was enough to
                    // make the next attempt succeed with nobody asked (seen live: a
                    // paused contact reconnected ~18s after being declined).
                    //
                    // Refusing also withdraws any dial of our own to that peer: having
                    // declined them, a pending attempt of ours must not be read as consent.
                    state_container
                        .outgoing_peer_connect_attempts
                        .remove(&peer_conn_type.get_original_target_cid());
                    PeerSignal::PostConnect {
                        peer_conn_type,
                        ticket_opt,
                        invitee_response,
                        session_security_settings,
                        udp_mode,
                        session_password: None,
                    }
                }

                PeerSignal::PostConnect {
                    peer_conn_type,
                    ticket_opt,
                    invitee_response,
                    session_security_settings,
                    udp_mode,
                    session_password,
                } => {
                    let session_password = session_password.unwrap_or_default();
                    if state_container
                        .outgoing_peer_connect_attempts
                        .contains_key(&peer_conn_type.get_original_target_cid())
                    {
                        log::warn!(target: "citadel", "{} is already attempting to connect to {}", peer_conn_type.get_original_session_cid(), peer_conn_type.get_original_target_cid())
                    }

                    state_container.store_session_password(
                        peer_conn_type.get_original_target_cid(),
                        session_password,
                    );

                    // in case the ticket gets mapped during simultaneous_connect, store locally.
                    // A dial keeps an accept it displaces: that accept's exchange may be under
                    // way (`displaced_accept`).
                    let target = peer_conn_type.get_original_target_cid();
                    let previous = state_container
                        .outgoing_peer_connect_attempts
                        .remove(&target);
                    let attempt = displaced_accept::record(
                        previous,
                        ticket,
                        session_security_settings,
                        invitee_response.is_some(),
                    );
                    let _ = state_container
                        .outgoing_peer_connect_attempts
                        .insert(target, attempt);
                    PeerSignal::PostConnect {
                        peer_conn_type,
                        ticket_opt,
                        invitee_response,
                        session_security_settings,
                        udp_mode,
                        session_password: None,
                    }
                }

                n => n,
            };

            let ratchet = state_container
                .get_endpoint_container(C2S_IDENTITY_CID)?
                .ratchet_manager
                .get_ratchet(None)
                .unwrap();
            let packet = super::packet_crafter::peer_cmd::craft_peer_signal(
                &ratchet,
                signal_processed,
                ticket,
                timestamp,
                security_level,
            )?;

            to_primary_stream
                .unbounded_send(packet)
                .map_err(|err| NetworkError::socket(err.to_string()))
        } else {
            Err(error!(ErrorCode::SessionInvalidConfiguration))
        }
    }

    pub fn process_inbound_packet_udp(
        &self,
        mut packet: HdpPacket,
        accessor: &EndpointCryptoAccessor<R>,
    ) -> Result<(), NetworkError> {
        if packet.get_length() < HDP_HEADER_BYTE_LEN {
            return Ok(());
        }
        crate::proto::seal_identity::bind_to_session(
            self.is_server,
            self.session_cid.get(),
            packet.as_bytes_mut(),
        );

        if let Some((header, _)) = packet.parse() {
            // we only process streaming packets
            if header.cmd_aux != packet_flags::cmd::aux::udp::STREAM {
                // discard any keep alives
                return Ok(());
            }

            let hr_version = header.entropy_bank_version.get();
            let mut endpoint_cid_info = None;
            match check_proxy(
                self.session_cid.get(),
                header.cmd_primary,
                header.cmd_aux,
                header.session_cid.get(),
                header.target_cid.get(),
                self,
                &mut endpoint_cid_info,
                ReceivePortType::UnorderedUnreliable,
                packet,
            ) {
                Some(packet) => {
                    match packet_processor::udp_packet::process_udp_packet(
                        self, packet, hr_version, accessor,
                    ) {
                        Ok(PrimaryProcessorResult::Void) => Ok(()),

                        Ok(PrimaryProcessorResult::EndSession(err)) => {
                            // stop the UDP stream
                            log::warn!(target: "citadel", "UDP session ending: {err:?}");
                            Err(NetworkError::generic(err.to_string()))
                        }

                        Err(err) => {
                            // stop the UDP stream
                            log::warn!(target: "citadel", "UDP session ending: {err:?}");
                            Err(err)
                        }

                        _ => Ok(()),
                    }
                }

                None => Ok(()),
            }
        } else {
            log::error!(target: "citadel", "A packet was unable to be parsed");
            Ok(())
        }
    }

    /// Returns true if the disconnect initiate was a success, false if not. An error returns if something else occurs
    pub fn initiate_disconnect(&self, ticket: Ticket) -> Result<bool, NetworkError> {
        let session = self;
        if !session.state.is_connected() {
            log::error!(target: "citadel", "Must be connected to HyperLAN in order to start disconnect")
        }

        // Record the pending disconnect BEFORE sending STAGE0: if the session dies before the
        // FINAL ack arrives (lost FINAL / socket race), the D/C signal resolves the caller's
        // `disconnect()` future with this ticket instead of leaving it waiting forever.
        session.pending_c2s_disconnect_ticket.set(Some(ticket));

        let accessor = EndpointCryptoAccessor::C2S(session.state_container.clone());
        accessor
            .borrow_hr(None, |hr, state_container| {
                let timestamp = session.time_tracker.get_global_time_ns();
                let security_level = state_container
                    .session_security_settings
                    .as_ref()
                    .map(|r| r.security_level)
                    .unwrap();
                let to_primary_stream = session.to_primary_stream.as_ref().unwrap();
                let to_kernel_tx = &session.kernel_tx;
                let disconnect_stage0_packet = packet_crafter::do_disconnect::craft_stage0(
                    hr,
                    ticket,
                    timestamp,
                    security_level,
                );
                Self::send_to_primary_stream_closure(
                    to_primary_stream,
                    to_kernel_tx,
                    disconnect_stage0_packet,
                    Some(ticket),
                    self.session_cid.get(),
                )
            })?
            .map(|_| true)
    }
}

impl<R: Ratchet, T: PlatformOps> CitadelSessionInner<R, T> {
    /// Stores the proposed credentials into the register state container
    pub(crate) fn store_proposed_credentials(&mut self, proposed_credentials: ProposedCredentials) {
        let mut state_container = inner_mut_state!(self.state_container);
        state_container.register_state.transient_mode =
            Some(proposed_credentials.is_passwordless());
        state_container.connect_state.proposed_credentials = Some(proposed_credentials);
    }

    /// When a successful login occurs, this function gets called. Must return any AsRef<[u8]> type
    pub(super) fn create_welcome_message(&self, cid: u64) -> String {
        format!(
            "Citadel login::success. Welcome to the Post-quantum network. Implicated CID: {cid}"
        )
    }

    pub(super) fn create_register_success_message(&self) -> String {
        "Citadel register::success. Welcome to your new post-quantum network! Login to interact with your new network".to_string()
    }

    /// If the previous state was not a login fail, then the unwrap_or case will occur
    #[allow(unused)]
    pub(super) fn can_reconnect(&self) -> bool {
        let current_time = self.time_tracker.get_global_time_ns();
        // if there was no failure, the value will be much larger than the initial locckout time, thus returning true
        if let Some(fail_time) = inner_state!(self.state_container).connect_state.fail_time {
            // if the gap between the current time and the fail time is enough, then reconnection is possible
            current_time - fail_time > INITIAL_RECONNECT_LOCKOUT_TIME_NS
        } else {
            // No fail means reconnection is possible
            true
        }
    }

    /// This will panic if cannot be sent
    #[inline]
    #[allow(clippy::result_large_err)]
    pub fn send_to_kernel(&self, msg: NodeResult<R>) -> Result<(), SendError<NodeResult<R>>> {
        self.kernel_tx.unbounded_send(msg)
    }

    /// Gives up this attempt's provisional slot now, rather than when the session's task winds
    /// down. A login that has failed must release it BEFORE anyone can learn of the failure: the
    /// client before telling its kernel (whose caller may retry at once, and found the slot for
    /// the server's address still taken: "Localhost is already trying to connect"), the server
    /// before its FAILURE reply (a retry's SYN found the refused attempt still provisional under
    /// the CID and was turned away as a competing login). Idempotent: the session's own
    /// teardown clears the same entry, matched by `init_time`.
    pub(crate) fn release_provisional_slot(&self) {
        self.session_manager
            .clear_provisional_session(&self.provisional_key, self.init_time);
    }

    /// Reports a failed connect to the kernel, after releasing the attempt's provisional slot.
    #[allow(clippy::result_large_err)]
    pub(crate) fn fail_connect(&self, fail: ConnectFail) -> Result<(), SendError<NodeResult<R>>> {
        self.release_provisional_slot();
        self.send_to_kernel(NodeResult::ConnectFail(fail))
    }

    /// Returns ICE server configurations derived from the session's STUN and TURN servers.
    #[cfg(target_family = "wasm")]
    pub fn p2p_ice_servers(&self) -> Vec<crate::proto::misc::wasm_io::IceServerConfig> {
        let mut servers = Vec::new();
        // The configured entries are validated `host:port` endpoints; ICE wants STUN URLs.
        for endpoint in self.stun_servers.iter() {
            servers.push(crate::proto::misc::wasm_io::IceServerConfig {
                urls: vec![format!("stun:{endpoint}")],
                username: None,
                credential: None,
            });
        }
        if let Some(turn) = &self.turn_servers {
            for cfg in turn {
                servers.push(crate::proto::misc::wasm_io::IceServerConfig {
                    urls: vec![cfg.url.clone()],
                    username: Some(cfg.username.clone()),
                    credential: Some(cfg.credential.clone()),
                });
            }
        }
        servers
    }

    /// Will send the message to the primary stream, and will alert the kernel if the stream's connector is full
    pub fn send_to_primary_stream(
        &self,
        ticket: Option<Ticket>,
        msg: BytesMut,
    ) -> Result<(), NetworkError> {
        let tx = self
            .to_primary_stream
            .as_ref()
            .ok_or_else(|| error!(ErrorCode::SessionPrimaryStreamSenderAbsent))?;
        // One body for both senders (S-C2): the stream's refusal is reported to the kernel and
        // returned as `SessionPrimaryStreamClosed`.
        CitadelSession::<R, T>::send_to_primary_stream_closure(
            tx,
            &self.kernel_tx,
            msg,
            ticket,
            self.session_cid.get(),
        )
    }

    /// will try a running a function, and if an error occurs, will send error to Kernel
    pub fn try_action<U, E: ToString>(
        &self,
        ticket: Option<Ticket>,
        fx: impl FnOnce() -> Result<U, E>,
    ) -> Result<U, NetworkError> {
        match (fx)().map_err(|err| NetworkError::generic(err.to_string())) {
            Err(err) => {
                self.send_to_kernel(NodeResult::InternalServerError(InternalServerError {
                    ticket_opt: ticket,
                    message: err.to_string(),
                    cid_opt: self.session_cid.get(),
                }))
                .map_err(|err| NetworkError::generic(err.to_string()))?;
                Err(err)
            }

            res => res,
        }
    }

    /// Stops the future from running
    pub fn shutdown(&self) {
        self.state.set(SessionState::Disconnecting);
        let _ = inner!(self.stopper_tx).send(());
    }

    pub(crate) fn initiate_deregister(
        &self,
        _virtual_connection_type: VirtualConnectionType,
        ticket: Ticket,
    ) -> Result<(), NetworkError> {
        log::trace!(target: "citadel", "Initiating deregister process ...");
        let accessor = EndpointCryptoAccessor::C2S(self.state_container.clone());
        accessor.borrow_hr(None, |hr, state_container| {
            let timestamp = self.time_tracker.get_global_time_ns();
            let security_level = state_container
                .session_security_settings
                .map(|r| r.security_level)
                .unwrap();
            let stage0_packet =
                packet_crafter::do_deregister::craft_stage0(hr, timestamp, security_level);

            state_container.deregister_state.on_init(timestamp, ticket);
            self.send_to_primary_stream(Some(ticket), stage0_packet)
        })?
    }

    pub(crate) fn is_provisional(&self) -> bool {
        let state = self.state.get();
        state != SessionState::Connected && state != SessionState::Disconnecting
    }

    /// `deliberate` names the close when the caller knows it was one (this node's own
    /// disconnect, answered by the server's FINAL); a session that ends under a pending
    /// application disconnect is that disconnect too.
    pub(crate) fn send_session_dc_signal<S: Into<String>>(
        &self,
        ticket: Option<Ticket>,
        disconnect_success: bool,
        msg: S,
        deliberate: Option<citadel_link::CloseReason>,
    ) {
        // Only a session that connected has a disconnect to report. One that never got there may
        // still hold a CID (a registered account's login carries it from the start); its
        // "Session dropped" reached the connect's ticket ahead of the reason the login failed.
        let Some(session_cid) = self.session_cid.get().filter(|_| self.admitted.get()) else {
            log::trace!(target: "citadel", "Skipping D/C signal - the session never connected");
            let _ = self.dc_signal_sender.take(); // Consume the sender to prevent future sends
            return;
        };

        // Get the unique session identifier for tracking
        let session_ticket = self.kernel_ticket.get();

        // Check if we've already sent a disconnect signal for this unique session.
        // This prevents duplicate signals from multiple code paths (Drop, explicit disconnect, etc.)
        // NOTE: Use self.disconnect_tracker directly (not through session_manager) to avoid
        // deadlock when called from Drop while session_manager lock is held.
        if !self.disconnect_tracker.try_c2s_disconnect(session_ticket) {
            log::trace!(target: "citadel", "Skipping D/C signal - already sent for session {:?}", session_ticket);
            let _ = self.dc_signal_sender.take(); // Consume the sender to prevent future sends
            return;
        }

        if let Some(tx) = self.dc_signal_sender.take() {
            let conn_type = Some(ClientConnectionType::Server { session_cid });
            self.state.set(SessionState::Disconnecting);
            let disconnect_token = Some(DisconnectToken {
                cid: session_cid,
                connection_id: session_ticket,
            });
            // An application-initiated disconnect must resolve with ITS ticket even when the
            // session ends abruptly (lost FINAL): the caller's `disconnect()` future is keyed by
            // that ticket, and from its perspective the outcome is success — the session is gone.
            let pending_dc = self.pending_c2s_disconnect_ticket.take();
            let own_disconnect =
                citadel_link::CloseReason::Local(citadel_link::ShutdownReason::Shutdown);
            let (ticket, disconnect_success, reason) = match (ticket, pending_dc) {
                (Some(explicit), _) => (explicit, disconnect_success, deliberate),
                (None, Some(pending)) => (pending, true, Some(own_disconnect)),
                (None, None) => (session_ticket, disconnect_success, deliberate),
            };
            let _ = tx.unbounded_send(NodeResult::Disconnect(Disconnect {
                ticket,
                cid_opt: Some(session_cid),
                success: disconnect_success,
                conn_type,
                message: msg.into(),
                disconnect_token,
                reason,
            }));
        }
    }

    pub(crate) fn disable_dc_signal(&self) {
        let _ = self.dc_signal_sender.take();
    }
}

// On the inner value, not the `CitadelSession` handle: this runs exactly once, when the last
// reference goes. The handle's Drop checked `strong_count() == 1`, which is not atomic with the
// decrement that follows it, so under `multi-threaded` two handles released at once on two
// threads could each see 2 and neither send the signal. The node then never learned the session
// had ended (CI on PR #318: "[member] never saw its session end when the server stopped", and a
// 1 ms pause after that check reproduces it on every run).
impl<R: Ratchet, T: PlatformOps> Drop for CitadelSessionInner<R, T> {
    fn drop(&mut self) {
        log::trace!(target: "citadel", "*** Dropping HdpSession {:?} ***", self.session_cid.get());
        // Only send disconnect signal for sessions that were actually connected (have a CID)
        // and are not provisional
        if self.is_provisional() || self.session_cid.get().is_none() {
            log::trace!(target: "citadel", "Session dropped without D/C signal | provisional: {} | has_cid: {}",
                self.is_provisional(), self.session_cid.get().is_some());
            self.disable_dc_signal();
        } else {
            log::warn!(target: "citadel", "[DC_SIGNAL:Drop] Session being dropped | cid: {:?} | is_provisional: {}",
                self.session_cid.get(), self.is_provisional());
            self.send_session_dc_signal(None, false, "Session dropped", None);
        }

        let _ = inner!(self.stopper_tx).send(());
        // The tracker is node-wide; this session's records are only consulted while it lives.
        self.disconnect_tracker
            .clear_session(self.kernel_ticket.get());
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[doc(hidden)]
pub struct UserMessage {
    pub ticket: Ticket,
    pub packet: SecBuffer,
    pub target: VirtualTargetType,
    pub security_level: SecurityLevel,
    /// Set on receipt when the message floor refused this frame (§5.3 C4/C5). Never on the wire.
    #[serde(skip)]
    pub refused: bool,
}

#[derive(Debug)]
#[doc(hidden)]
pub struct Group {
    pub ticket: Ticket,
    pub broadcast: GroupBroadcast,
    /// A message's place in the session's send window, returned if it is never written.
    pub(crate) credit: Option<crate::proto::peer::group_send_window::Credit>,
}

#[derive(Debug)]
#[doc(hidden)]
pub enum SessionRequest {
    SendMessage(RatchetMessage<MessengerLayerOrderedMessage<UserMessage>>),
    Group(Group),
}
