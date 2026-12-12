//! Kernel Module for Citadel Protocol
//!
//! This module implements the core kernel functionality that bridges the high-level API
//! with the low-level protocol implementation. It provides runtime management,
//! asynchronous execution, and event handling for the Citadel Protocol.
//!
//! # Features
//!
//! - Asynchronous runtime management
//! - Event-driven architecture
//! - Multi-threaded execution support
//! - Configurable concurrency control
//! - Account management integration
//! - Protocol type abstraction
//! - Session security management
//!
//! # Important Notes
//!
//! - Single-threaded lower level, multi-threaded upper level
//! - Configurable concurrency limits for event handling
//! - Handles both client and server node types
//! - Integrates with account management system
//! - Supports multiple underlying protocols
//!
//! # Related Components
//!
//! - `kernel_communicator`: Asynchronous callback handling
//! - `kernel_executor`: Multi-threaded runtime management
//! - `kernel_trait`: High-level API interface
//! - `HdpServer`: Low-level protocol implementation
//! - `AccountManager`: User account management

use crate::proto::session::ServerOnlySessionInitSettings;
use citadel_crypt::ratchets::Ratchet;
use citadel_io::tokio::macros::support::Future;
use citadel_user::account_manager::AccountManager;
use citadel_wire::hypernode_type::NodeType;

use crate::error::NetworkError;
use crate::macros::ContextRequirements;
use crate::proto::misc::platform_ops::PlatformOps;
use citadel_io::ServerMode;

/// for handling easy asynchronous callbacks
pub mod kernel_communicator;
/// The mid-level entity in this crate which uses a multithreaded tokio runtime
/// with a single-threaded lower-level [HdpServer]
pub mod kernel_executor;
/// The entity which interfaces the lower-level [HdpServer] and the higher-level API
pub mod kernel_trait;

pub trait RuntimeFuture: Future<Output = Result<(), NetworkError>> + ContextRequirements {}
impl<T: Future<Output = Result<(), NetworkError>> + ContextRequirements> RuntimeFuture for T {}

/// On native, wraps a real tokio runtime Handle (needed for multi-threaded spawn).
/// On WASM (always single-threaded), the handle is unused so we substitute `()`.
pub type RuntimeHandle = citadel_io::RuntimeHandle;

#[derive(Default, Debug, Clone, Eq, PartialEq)]
/// Used for fine-tuning parameters within the [`KernelExecutor`]
pub struct KernelExecutorSettings {
    max_concurrency: Option<usize>,
}

impl KernelExecutorSettings {
    /// Determines the maximum number of concurrent asynchronous subroutines executed for
    /// [`NetKernel::on_node_event_received`]. Default is None, implying there is no limit
    pub fn with_max_concurrency(mut self, max_concurrency: impl Into<Option<usize>>) -> Self {
        self.max_concurrency = max_concurrency.into();
        self
    }
}

pub struct KernelExecutorArguments<K, R: Ratchet, T: PlatformOps> {
    pub rt: RuntimeHandle,
    pub hypernode_type: NodeType,
    pub account_manager: AccountManager<R, R>,
    pub kernel: K,
    pub underlying_proto: ServerMode<T>,
    pub client_config: Option<T::ClientConfig>,
    pub kernel_executor_settings: KernelExecutorSettings,
    pub stun_servers: citadel_wire::stun_servers::StunServers,
    /// When a direct P2P route is trusted, and when it is demoted to the server relay.
    pub turn_servers: Option<Vec<crate::proto::session::TurnServerConfig>>,
    pub direct_path: crate::proto::peer::direct_probe::DirectPathPolicy,
    pub max_security_level: citadel_types::crypto::MaxSecurityLevel,
    pub revfs_keys: Option<citadel_crypt::revfs_seal::RevfsKeys>,
    /// The accounts' identity keys and their pins of peers' keys, which sign and check every P2P
    /// key exchange (`proto::peer::kex_auth`); `None` when this node signs and checks none.
    pub p2p_kex_identity: Option<crate::proto::peer::kex_auth::P2pKexIdentities>,
    pub server_only_session_init_settings: Option<ServerOnlySessionInitSettings>,
    pub websocket_listener: Option<citadel_io::WebSocketListen>,
    /// A server's WebTransport listener and a client's WebTransport routes.
    pub webtransport: citadel_io::WebTransportSetup,
    /// Pre-built listener for serverless server-role mode.
    /// When `Some`, `CitadelNode::init()` skips `T::bind()` and uses this listener.
    pub pre_built_listener: Option<T::Listener>,
    /// How the node keeps its links (`proto::link`). Required: there is no default mode.
    pub link_mode: crate::proto::link::LinkManagerMode,
    /// What the node opens a direct path to a peer on.
    pub direct_transports: crate::proto::peer::webrtc_path::transports::DirectTransports,
}
