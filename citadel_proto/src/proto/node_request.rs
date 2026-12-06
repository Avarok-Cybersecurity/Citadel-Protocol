//! Node Request Management
//!
//! This module defines the request types and structures used for communication between nodes
//! in the Citadel Protocol. It provides a comprehensive set of request types for managing
//! node connections, authentication, file transfers, and peer-to-peer communication.
//!
//! # Features
//! - Node registration and connection management
//! - Secure file transfer operations
//! - Peer-to-peer command handling
//! - Group broadcast functionality
//! - Session security and authentication
//! - Key rotation and rekeying operations
//!
//! # Important Notes
//! - All requests support ticket tracking for asynchronous response handling
//! - Security settings are configurable per session
//! - File operations support configurable security levels
//! - Password-based authentication uses SHA-256 hashing
//!
//! # Related Components
//! - `SessionManager`: Handles request processing and session management
//! - `AuthenticationRequest`: Manages authentication credentials
//! - `VirtualConnectionType`: Defines connection types between nodes
//! - `SecurityLevel`: Specifies encryption and security parameters
//!
use crate::auth::AuthenticationRequest;
use crate::prelude::{GroupBroadcast, PeerSignal, VirtualTargetType};
use crate::proto::state_container::VirtualConnectionType;
use citadel_crypt::scramble::streaming_crypt_scrambler::ObjectSource;
use citadel_types::crypto::{PreSharedKey, SecurityLevel};
use citadel_types::proto::TransferType;
use citadel_types::proto::{ConnectMode, SessionSecuritySettings, UdpMode};
use citadel_user::auth::proposed_credentials::ProposedCredentials;
use std::fmt::{Debug, Formatter};
use std::net::SocketAddr;
use std::path::PathBuf;

pub struct RegisterToHypernode {
    pub remote_addr: SocketAddr,
    pub proposed_credentials: ProposedCredentials,
    pub static_security_settings: SessionSecuritySettings,
    // Some servers require a password in order to register and connect. By default, it is empty.
    pub session_password: PreSharedKey,
    /// The server's WebSocket URL, for a server reached through an HTTP edge rather than at
    /// `remote_addr` itself (`remote_addr` is then what the URL's host resolved to). The account
    /// remembers it, so later credentialed connects dial it too. `None` dials `remote_addr`.
    pub endpoint: Option<citadel_io::WebSocketEndpoint>,
    /// The password as the user typed it (trimmed, as `ProposedCredentials::new_register` trims
    /// it), for a post-quantum registration. The server never sees it: the client turns it into
    /// an ML-KEM key. `None` registers the legacy way, as does a server with no post-quantum
    /// settings.
    pub password: Option<citadel_types::crypto::SecBuffer>,
    /// What this connection demands of the server's certificate. Required: there is no default.
    pub cert_verification: citadel_io::CertVerification,
    /// The registration's admission token, for a server that asks for one (see
    /// `citadel_user::auth::pq::admission`). Sent only inside the post-quantum channel.
    pub admission: Option<String>,
    /// The server's canonical domain, which the new account's recovery phrase is bound to. A new
    /// account is given the phrase only with this; `None` registers an account with no recovery
    /// credential until the user makes a phrase.
    pub recovery_domain: Option<String>,
}

pub use super::node_request_device::{DeviceEnrolment, EnrolDevice, NewDeviceAsk};

/// Recovers an account on this device, which holds no bundle for it, with the account's recovery
/// phrase (see `pq_sign_in::recover`). The server installs the new device's bundle in place of
/// every other device's. Answered with `NodeResult::RecoverOkay`, or a `RegisterFailure` that
/// reads exactly the same for a wrong phrase, an unknown name, a throttled or refused attempt.
pub struct RecoverAccount {
    pub remote_addr: SocketAddr,
    /// The server's WebSocket URL, as for `RegisterToHypernode::endpoint`.
    pub endpoint: Option<citadel_io::WebSocketEndpoint>,
    pub static_security_settings: SessionSecuritySettings,
    pub session_password: PreSharedKey,
    /// What this connection demands of the server's certificate. Required: there is no default.
    pub cert_verification: citadel_io::CertVerification,
    pub recovery: AccountRecovery,
}

/// Which account to recover, with what, and what to call this device.
#[derive(Clone, Debug)]
pub struct AccountRecovery {
    pub username: String,
    /// The phrase as this server knows it: the seed, bound to the server's canonical domain.
    pub phrase: citadel_user::auth::pq::phrase::RecoveryPhrase,
    /// 1 to 64 characters, shown with the account's security events.
    pub device_label: String,
    /// The admission token (a Turnstile response for the `recover` action), for a server that
    /// asks for one. Sent only inside the new key exchange's channel.
    pub admission: Option<String>,
}

pub struct PeerCommand {
    pub session_cid: u64,
    pub command: PeerSignal,
}

pub struct DeregisterFromHypernode {
    pub session_cid: u64,
    pub v_conn_type: VirtualConnectionType,
}

pub struct ConnectToHypernode {
    pub auth_request: AuthenticationRequest,
    pub connect_mode: ConnectMode,
    pub udp_mode: UdpMode,
    pub keep_alive_timeout: Option<u64>,
    pub session_password: PreSharedKey,
    pub session_security_settings: SessionSecuritySettings,
    /// What this connection demands of the server's certificate. Required: there is no default.
    pub cert_verification: citadel_io::CertVerification,
}

pub struct ReKey {
    pub v_conn_type: VirtualTargetType,
}

// Also used for updating objects
pub struct SendObject {
    pub source: Box<dyn ObjectSource>,
    pub chunk_size: Option<usize>,
    pub session_cid: u64,
    pub v_conn_type: VirtualTargetType,
    pub transfer_type: TransferType,
}

pub struct PullObject {
    pub v_conn: VirtualConnectionType,
    pub virtual_dir: PathBuf,
    pub delete_on_pull: bool,
    pub transfer_security_level: SecurityLevel,
}

pub struct DeleteObject {
    pub v_conn: VirtualConnectionType,
    pub virtual_dir: PathBuf,
    pub security_level: SecurityLevel,
}

pub struct GroupBroadcastCommand {
    pub session_cid: u64,
    pub command: GroupBroadcast,
}

pub struct DisconnectFromHypernode {
    pub session_cid: u64,
}

/// Supplies (`Some`) or withdraws (`None`) the TURN relay configuration for the next P2P attempt
/// between `session_cid` and `peer_cid`. Both peers must supply one for the relay to be used; it is
/// consumed by that attempt. Local only — credentials are never sent over the wire.
pub struct SetPeerTurnConfig {
    pub session_cid: u64,
    pub peer_cid: u64,
    pub config: Option<citadel_wire::udp_traversal::turn_relay::TurnRelayConfig>,
}

/// Sends a liveness probe to the server of `session_cid` now and reports its round trip, or that
/// no answer came within `timeout` (see `proto::server_probe`).
pub struct ProbeServer {
    pub session_cid: u64,
    pub timeout: std::time::Duration,
}

/// Ends the C2S session `session_cid` locally, without waiting for the server's ack (see
/// `proto::session_abandon`). Answered with a [`NodeResult::Disconnect`](crate::proto::node_result::NodeResult)
/// under the request's ticket once the session has dropped.
pub struct AbandonSession {
    pub session_cid: u64,
}

/// Heals the C2S session `session_cid`'s path, found dead, over a new one (see
/// `proto::session_repath`). Answered with a `NodeResult::Repath` saying whether it heals.
pub struct RepathSession {
    pub session_cid: u64,
}

/// Aborts the connect (or registration) that `ticket` requested, at whatever stage it reached:
/// hashing, dialling, or the handshake (`proto::link`'s abort). Only the requester's own ticket
/// names it. A managed node frees what the connect held before reading its next request; a
/// legacy node ignores it.
pub struct AbortLink {
    pub ticket: crate::proto::remote::Ticket,
}

/// These are sent down the stack into the server. Most of the requests expect a ticket ID
/// in order for processes sitting above the [Kernel] to know how the request went
#[allow(variant_size_differences)]
pub enum NodeRequest {
    /// Sends a request to the underlying HdpSessionManager to begin connecting to a new client
    RegisterToHypernode(RegisterToHypernode),
    /// Recovers an account on a device that holds no bundle for it
    RecoverAccount(RecoverAccount),
    /// Enrols this device in an account with a grant from one of its signed-in devices
    EnrolDevice(EnrolDevice),
    /// A high-level peer command. Can be used to facilitate communications between nodes in the HyperLAN
    PeerCommand(PeerCommand),
    /// For submitting a de-register request
    DeregisterFromHypernode(DeregisterFromHypernode),
    /// Implicated CID, creds, connect mode, ratchets keys, TCP/TLS only, keep alive timeout, security settings
    ConnectToHypernode(ConnectToHypernode),
    /// Updates the entropy_bank for the given CID
    ReKey(ReKey),
    /// Sends or updates a file
    SendObject(SendObject),
    /// Pulls a file from the remote virtual encrypted filesystem
    PullObject(PullObject),
    /// Deletes a file from the remote virtual encrypted filesystem
    DeleteObject(DeleteObject),
    /// A group-message related command
    GroupBroadcastCommand(GroupBroadcastCommand),
    /// Tells the server to disconnect a session (implicated cid, target_cid)
    DisconnectFromHypernode(DisconnectFromHypernode),
    /// Sets the TURN relay configuration for the next P2P attempt with a peer
    SetPeerTurnConfig(SetPeerTurnConfig),
    /// Probes the server's liveness now, outside the keep-alive schedule
    ProbeServer(ProbeServer),
    /// Ends a C2S session locally, without the server's ack
    AbandonSession(AbandonSession),
    /// Heals a C2S session's path found dead, over a new one
    RepathSession(RepathSession),
    /// Aborts an in-flight connect by the ticket that requested it
    AbortLink(AbortLink),
    /// Returns a list of connected sessions
    GetActiveSessions,
    /// shutdown signal
    Shutdown,
}

impl NodeRequest {
    pub fn session_cid(&self) -> Option<u64> {
        match self {
            NodeRequest::RegisterToHypernode(_)
            | NodeRequest::RecoverAccount(_)
            | NodeRequest::EnrolDevice(_) => None,
            NodeRequest::PeerCommand(PeerCommand { session_cid, .. }) => Some(*session_cid),
            NodeRequest::DeregisterFromHypernode(DeregisterFromHypernode {
                session_cid, ..
            }) => Some(*session_cid),
            NodeRequest::ConnectToHypernode(connect) => connect.auth_request.session_cid(),
            NodeRequest::ReKey(rk) => Some(rk.v_conn_type.get_session_cid()),
            NodeRequest::SendObject(SendObject { session_cid, .. }) => Some(*session_cid),
            NodeRequest::PullObject(pull) => Some(pull.v_conn.get_session_cid()),
            NodeRequest::DeleteObject(del) => Some(del.v_conn.get_session_cid()),
            NodeRequest::GroupBroadcastCommand(GroupBroadcastCommand { session_cid, .. }) => {
                Some(*session_cid)
            }
            NodeRequest::DisconnectFromHypernode(DisconnectFromHypernode { session_cid }) => {
                Some(*session_cid)
            }
            NodeRequest::SetPeerTurnConfig(SetPeerTurnConfig { session_cid, .. }) => {
                Some(*session_cid)
            }
            NodeRequest::ProbeServer(ProbeServer { session_cid, .. }) => Some(*session_cid),
            NodeRequest::AbandonSession(AbandonSession { session_cid }) => Some(*session_cid),
            NodeRequest::RepathSession(RepathSession { session_cid }) => Some(*session_cid),
            NodeRequest::AbortLink(_) => None,
            NodeRequest::GetActiveSessions => None,
            NodeRequest::Shutdown => None,
        }
    }
}

impl Debug for NodeRequest {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "NodeRequest")
    }
}
