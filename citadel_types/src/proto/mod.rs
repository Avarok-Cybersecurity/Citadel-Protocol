use crate::crypto::{CryptoParameters, SecrecyMode, SecurityLevel};
use crate::prelude::HeaderObfuscatorSettings;
use crate::utils;
use packed_struct::derive::PrimitiveEnum_u8;
use serde::{Deserialize, Serialize};
use std::fmt::{Debug, Display, Formatter};
use std::path::PathBuf;
use strum::VariantNames;
#[cfg(feature = "typescript")]
use ts_rs::TS;
use uuid::Uuid;

mod group_delivery;
mod group_end;
mod group_limits;
mod group_order;
mod nat_class;
mod offer_strength;
mod path_plan;
#[cfg(test)]
mod path_plan_tests;
mod path_policy;
mod path_policy_error;
#[cfg(test)]
mod path_policy_tests;
pub mod timing;
mod transfer_failure;
pub use group_delivery::{GroupDelivery, NotDelivered, NotRelayed};
pub use group_end::{GroupEndReason, GroupStateSource};
pub use group_limits::{GroupMessageLimits, GroupMessageLimitsError, GroupMessageRefusal};
pub use group_order::{
    GroupLogLimits, GroupMessageId, GroupOrderBroken, GroupOrderInfo, GroupPosition,
    GroupReplayRefusal, MAX_SEALING_OVERHEAD_BYTES, MIN_REPLAY_BODY_BYTES,
};
pub use nat_class::{IpTranslationClass, NatClass, PortTranslationClass};
pub use offer_strength::{falls_short_of, stronger_offer};
pub use path_plan::{
    effective_plan, EffectivePlan, PairFeasibility, PathOffer, PathRestrictions, PlannedPath,
};
pub use path_policy::{
    PathClass, PathClasses, PathKind, PathPolicy, PathPolicyError, PathRule, MAX_ATTEMPT_TIMEOUT,
    MIN_ATTEMPT_TIMEOUT,
};
pub use transfer_failure::TransferFailure;

#[derive(Copy, Clone, Serialize, Deserialize, Debug)]
#[cfg_attr(feature = "typescript", derive(TS))]
#[cfg_attr(feature = "typescript", ts(export))]
/// How a client asks the server to treat a login for an account that the server
/// already holds a session for.
///
/// `force_login: false` — the server refuses the login ("Session Already
/// Connected") while it holds a session for the account.
///
/// `force_login: true` — once, and only once, the new connection has completed
/// full authentication (the static device key at SYN, the fresh session key
/// exchange, and the account credentials at connect STAGE0), the server stops the
/// session it holds for the account — its peers receive the ordinary disconnect
/// signal — and admits the new one with the same CID. Last authenticated login
/// wins. An attempt that fails any step never touches the existing session.
///
/// The server cannot tell a half-open session (the client vanished without a FIN
/// or RST reaching it) from a live one until its keep-alive expires — by default
/// up to an hour (a 45-minute timeout checked every 15 minutes) — so a client
/// that reconnects after losing its link should send `force_login: true`, or it
/// is locked out until then.
///
/// There is deliberately no `Default`: whether a login may displace another is a
/// decision every caller makes explicitly.
pub enum ConnectMode {
    Standard { force_login: bool },
    Fetch { force_login: bool },
}

impl ConnectMode {
    /// Whether this login may displace a session the server holds for the account.
    pub fn force_login(&self) -> bool {
        match self {
            Self::Standard { force_login } | Self::Fetch { force_login } => *force_login,
        }
    }
}

/// An object's length in bytes. A wasm32 node keeps files on disk, so it holds objects larger
/// than its 4 GB of address space can count; the wire form is the same either way.
#[cfg(not(target_family = "wasm"))]
pub type ObjectLength = usize;
#[cfg(target_family = "wasm")]
pub type ObjectLength = u64;

/// `bytes` as an [`ObjectLength`]: lossless wherever an object of that size can be held.
pub const fn object_length(bytes: u64) -> ObjectLength {
    bytes as ObjectLength
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[cfg_attr(feature = "typescript", derive(TS))]
#[cfg_attr(feature = "typescript", ts(export))]
pub struct VirtualObjectMetadata {
    pub name: String,
    pub date_created: String,
    pub author: String,
    pub plaintext_length: ObjectLength,
    pub group_count: usize,
    pub object_id: ObjectId,
    pub cid: u64,
    pub transfer_type: TransferType,
}

impl VirtualObjectMetadata {
    /// The object's length in bytes, in 64 bits on every target.
    #[allow(
        clippy::unnecessary_cast,
        reason = "`ObjectLength` is a usize except on wasm32"
    )]
    pub const fn length(&self) -> u64 {
        self.plaintext_length as u64
    }
}

#[derive(Copy, Clone, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
#[cfg_attr(feature = "typescript", derive(TS))]
#[cfg_attr(feature = "typescript", ts(export))]
#[repr(transparent)]
pub struct ObjectId(pub u128);

impl Debug for ObjectId {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl Display for ObjectId {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        Debug::fmt(self, f)
    }
}

impl ObjectId {
    pub fn random() -> Self {
        Uuid::new_v4().as_u128().into()
    }

    pub const fn zero() -> Self {
        Self(0)
    }
}

impl From<u128> for ObjectId {
    fn from(value: u128) -> Self {
        Self(value)
    }
}

impl VirtualObjectMetadata {
    pub fn serialize(&self) -> Vec<u8> {
        bincode::serialize(self).unwrap()
    }

    pub fn deserialize_from<'a, T: AsRef<[u8]> + 'a>(input: T) -> Option<Self> {
        citadel_io::decode::deserialize(input.as_ref()).ok()
    }

    pub fn get_security_level(&self) -> Option<SecurityLevel> {
        match &self.transfer_type {
            TransferType::FileTransfer => None,
            TransferType::RemoteEncryptedVirtualFilesystem { security_level, .. } => {
                Some(*security_level)
            }
        }
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[cfg_attr(feature = "typescript", derive(TS))]
#[cfg_attr(feature = "typescript", ts(export))]
pub enum ObjectTransferOrientation {
    Receiver { is_revfs_pull: bool },
    Sender,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "typescript", derive(TS))]
#[cfg_attr(feature = "typescript", ts(export))]
#[allow(variant_size_differences)]
pub enum ObjectTransferStatus {
    TransferBeginning,
    ReceptionBeginning(PathBuf, VirtualObjectMetadata),
    // relative group_id, total groups, Mb/s
    TransferTick(usize, usize, f32),
    ReceptionTick(usize, usize, f32),
    TransferComplete,
    ReceptionComplete,
    /// A failure named by text only. Kept for the paths that still report one this way and for
    /// readers of older producers; a failure with a code is [`Self::Failed`].
    Fail(String),
    /// A failure named by its stable error code.
    Failed(TransferFailure),
}

impl ObjectTransferStatus {
    pub fn is_tick_type(&self) -> bool {
        matches!(
            self,
            ObjectTransferStatus::TransferTick(_, _, _)
                | ObjectTransferStatus::ReceptionTick(_, _, _)
        )
    }

    /// Even if an error, returns true if the file transfer is done
    pub fn is_finished_type(&self) -> bool {
        matches!(
            self,
            ObjectTransferStatus::TransferComplete
                | ObjectTransferStatus::ReceptionComplete
                | ObjectTransferStatus::Fail(_)
                | ObjectTransferStatus::Failed(_)
        )
    }
}

impl std::fmt::Display for ObjectTransferStatus {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            ObjectTransferStatus::TransferBeginning => {
                write!(f, "Transfer beginning")
            }

            ObjectTransferStatus::ReceptionBeginning(_, vfm) => {
                write!(f, "Download for object {vfm:?} beginning")
            }

            ObjectTransferStatus::TransferTick(relative_group_id, total_groups, transfer_rate) => {
                utils::print_tick(f, *relative_group_id, *total_groups, *transfer_rate)
            }

            ObjectTransferStatus::ReceptionTick(relative_group_id, total_groups, transfer_rate) => {
                utils::print_tick(f, *relative_group_id, *total_groups, *transfer_rate)
            }

            ObjectTransferStatus::TransferComplete => {
                write!(f, "Transfer complete")
            }

            ObjectTransferStatus::ReceptionComplete => {
                write!(f, "Download complete")
            }

            ObjectTransferStatus::Fail(reason) => {
                write!(f, "Failure. Reason: {reason}")
            }

            ObjectTransferStatus::Failed(failure) => {
                write!(f, "Failure. Reason: {failure}")
            }
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Copy, Clone)]
#[cfg_attr(feature = "typescript", derive(TS))]
#[cfg_attr(feature = "typescript", ts(export))]
pub struct SessionSecuritySettings {
    pub security_level: SecurityLevel,
    pub secrecy_mode: SecrecyMode,
    pub crypto_params: CryptoParameters,
    pub header_obfuscator_settings: HeaderObfuscatorSettings,
}

#[derive(
    Debug,
    Serialize,
    Deserialize,
    Copy,
    Clone,
    Eq,
    PartialEq,
    Default,
    PrimitiveEnum_u8,
    strum::EnumString,
    strum::EnumIter,
    strum::EnumCount,
    strum_macros::VariantNames,
)]
#[cfg_attr(feature = "typescript", derive(TS))]
#[cfg_attr(feature = "typescript", ts(export))]
pub enum UdpMode {
    #[default]
    Disabled,
    Enabled,
}

impl UdpMode {
    pub fn variants() -> Vec<String> {
        Self::VARIANTS.iter().map(|s| s.to_string()).collect()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "typescript", derive(TS))]
#[cfg_attr(feature = "typescript", ts(export))]
pub enum MemberState {
    EnteredGroup { cids: Vec<u64> },
    LeftGroup { cids: Vec<u64> },
}

#[derive(Copy, Clone, Debug, PartialEq)]
#[cfg_attr(feature = "typescript", derive(TS))]
#[cfg_attr(feature = "typescript", ts(export))]
pub enum GroupMemberAlterMode {
    Leave,
    Kick,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[cfg_attr(feature = "typescript", derive(TS))]
#[cfg_attr(feature = "typescript", ts(export))]
/// Options for creating message groups
pub struct MessageGroupOptions {
    pub group_type: GroupType,
    pub id: u128,
    /// Whether the group uses the flat zero-trust CGKA or the Decentralized Hierarchy Encryption overlay.
    ///
    /// This and the relay options are absent from the TypeScript type, so a JSON caller that omits
    /// them gets their defaults. A bincode reader has no field names and reads every field: an
    /// encoding that stops early is refused.
    #[cfg_attr(feature = "typescript", ts(skip))]
    #[serde(default)]
    pub hierarchy: GroupHierarchyMode,
    /// Whether the server relays this group's broadcasts only to members online at the time: an
    /// offline member is never mailed them. For traffic that is stale by the time anyone reads it
    /// (presence, heartbeats). `false` mails them.
    #[cfg_attr(feature = "typescript", ts(skip))]
    #[serde(default)]
    pub ephemeral: bool,
    /// The caps the server holds each message to, or `None` for none. Caps that fail validation
    /// refuse the whole message.
    #[cfg_attr(feature = "typescript", ts(skip))]
    #[serde(default)]
    pub limits: Option<GroupMessageLimits>,
    /// The longest the server holds a broadcast for a member that is away, or `None` for the
    /// server's own maximum. A server never holds one longer than its maximum.
    #[cfg_attr(feature = "typescript", ts(skip))]
    #[serde(default)]
    pub retention: Option<std::time::Duration>,
    /// Whether the server keeps this group's broadcasts in one ordered log and replays it to a
    /// returning member from the last position it holds (see [`GroupLogLimits`]), or `None` to
    /// hold an away member's broadcasts for it alone, as before. The owner can turn it on later.
    #[cfg_attr(feature = "typescript", ts(skip))]
    #[serde(default)]
    pub replay: Option<GroupLogLimits>,
}

impl MessageGroupOptions {
    /// Whether these options ask the server for anything a server before group relay options
    /// cannot do. Such a server would ignore them, so a client refuses to create the group there.
    pub fn needs_relay_options(&self) -> bool {
        self.ephemeral || self.limits.is_some() || self.retention.is_some() || self.replay.is_some()
    }
}

impl Default for MessageGroupOptions {
    fn default() -> Self {
        Self {
            group_type: GroupType::Private,
            id: Uuid::new_v4().as_u128(),
            hierarchy: GroupHierarchyMode::default(),
            ephemeral: false,
            limits: None,
            retention: None,
            replay: None,
        }
    }
}

/// How a group's encryption is structured. `Flat` is the ordinary zero-trust CGKA where every member
/// shares one epoch key; `CommandHierarchy` adds the Decentralized Hierarchy Encryption overlay where a
/// superior can read its subordinates' messages (see [`ReadPolicy`]).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Default)]
pub enum GroupHierarchyMode {
    /// Flat zero-trust group: one shared epoch key, no command hierarchy.
    #[default]
    Flat,
    /// Command-hierarchy overlay: members occupy a [`CommandPath`]; superiors read their subtree.
    CommandHierarchy {
        /// Who can read each message.
        read_policy: ReadPolicy,
        /// Initial rank assignment (member cid → command path), set by the owner at group creation.
        /// Consumed **owner-locally** to seed the hierarchy and never forwarded to the relay (the owner
        /// neutralizes this before the `Create` leaves the node), so command-structure labels stay off
        /// the wire; only the owner and the assigned members (via E2E-sealed node secrets) learn them.
        #[serde(default)]
        ranks: std::collections::HashMap<u64, CommandPath>,
    },
}

/// Who can read a hierarchy-group message.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadPolicy {
    /// Only the sender's command path + its ancestors (superiors).
    SuperiorOnly,
    /// Everyone in the flat group reads normally; superiors additionally retain a subtree audit capability.
    BroadcastAudit,
}

/// A position in a command hierarchy: ordered segments from the root (e.g. `/HQ/Bn1/Co-A/Plt-2`). An
/// empty path is the root authority. `is_ancestor_of` is the "superior reads subordinate" predicate.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct CommandPath(pub Vec<String>);

impl CommandPath {
    /// The root authority path (empty).
    pub fn root() -> Self {
        CommandPath(Vec::new())
    }

    /// Parse `/HQ/Bn1/Co-A` into segments (slashes split; empty segments ignored).
    pub fn parse(path: &str) -> Self {
        CommandPath(
            path.split('/')
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect(),
        )
    }

    /// A child path with one more segment.
    pub fn child(&self, segment: &str) -> Self {
        let mut segs = self.0.clone();
        segs.push(segment.to_string());
        CommandPath(segs)
    }

    /// Depth (number of segments).
    pub fn depth(&self) -> usize {
        self.0.len()
    }

    /// Whether `self` is an ancestor of (or equal to) `other` — i.e. `self` is a prefix of `other`.
    pub fn is_ancestor_of(&self, other: &CommandPath) -> bool {
        other.0.len() >= self.0.len() && other.0[..self.0.len()] == self.0[..]
    }
}

#[derive(Serialize, Deserialize, Debug, Eq, PartialEq, Copy, Clone)]
#[cfg_attr(feature = "typescript", derive(TS))]
#[cfg_attr(feature = "typescript", ts(export))]
pub enum GroupType {
    /// A public group is a group where any user registered to the owner can join
    Public,
    /// A private group is a group where the group can only be joined when the owner
    /// sends out Invitation requests to mutually-registered peers
    Private,
}

#[derive(Copy, Clone, Hash, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "typescript", derive(TS))]
#[cfg_attr(feature = "typescript", ts(export))]
pub struct MessageGroupKey {
    pub cid: u64,
    pub mgid: u128,
}

impl MessageGroupKey {
    pub fn new(cid: u64, mgid: u128) -> Self {
        Self { cid, mgid }
    }
}

impl std::fmt::Debug for MessageGroupKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self}")
    }
}

impl std::fmt::Display for MessageGroupKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}:{}]", self.cid, self.mgid)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "typescript", derive(TS))]
#[cfg_attr(feature = "typescript", ts(export))]
pub enum TransferType {
    FileTransfer,
    RemoteEncryptedVirtualFilesystem {
        virtual_path: PathBuf,
        security_level: SecurityLevel,
    },
}

// =============================================================================
// Connection Types
// =============================================================================

/// Type of client-to-server connection.
///
/// Used for C2S disconnect events and peer discovery requests.
/// For P2P connections, use [`PeerConnectionType`] instead.
///
/// # Variants
///
/// - `Server`: Standard client-to-server connection (most common)
/// - `Extended`: Connection through federated server network (future feature)
///
/// # Network Topology
///
/// ```text
/// Standard Mode:          Extended Mode:
/// ┌────────┐              ┌────────┐      icid        ┌────────┐
/// │ Client │◄─────────────│ Server │◄────────────────►│ Server │
/// └────────┘  session_cid └────────┘                  └────────┘
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "typescript", derive(TS))]
#[cfg_attr(feature = "typescript", ts(export))]
pub enum ClientConnectionType {
    /// Standard client-to-server connection.
    Server {
        /// The session CID for this connection
        session_cid: u64,
    },
    /// Extended mode: client connected through federated server network.
    ///
    /// In Extended mode, multiple central servers are interconnected.
    /// **NOTE**: Not yet implemented - reserved for future use.
    Extended {
        /// The session CID for the client's connection to their home server
        session_cid: u64,
        /// The interserver connection identifier (icid) for server-to-server link
        interserver_cid: u64,
    },
}

impl ClientConnectionType {
    /// Returns the session CID for this connection.
    #[inline]
    pub fn session_cid(&self) -> u64 {
        match self {
            ClientConnectionType::Server { session_cid } => *session_cid,
            ClientConnectionType::Extended { session_cid, .. } => *session_cid,
        }
    }

    /// Returns the interserver CID if this is an Extended connection.
    #[inline]
    pub fn interserver_cid(&self) -> Option<u64> {
        match self {
            ClientConnectionType::Server { .. } => None,
            ClientConnectionType::Extended {
                interserver_cid, ..
            } => Some(*interserver_cid),
        }
    }
}

impl Display for ClientConnectionType {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            ClientConnectionType::Server { session_cid } => {
                write!(f, "C2S Server (cid={session_cid})")
            }
            ClientConnectionType::Extended {
                session_cid,
                interserver_cid,
            } => {
                write!(
                    f,
                    "C2S Extended (cid={session_cid}, icid={interserver_cid})"
                )
            }
        }
    }
}

/// Type of peer-to-peer connection.
///
/// Used in peer signaling to identify P2P connections between clients.
///
/// # Variants
///
/// - `LocalGroupPeer`: Both peers connected to the same server
/// - `ExternalGroupPeer`: Peers connected to different servers (federated)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "typescript", derive(TS))]
#[cfg_attr(feature = "typescript", ts(export))]
pub enum PeerConnectionType {
    /// P2P connection where both peers are on the same server.
    LocalGroupPeer {
        /// This client's session CID
        session_cid: u64,
        /// The peer's CID
        peer_cid: u64,
    },
    /// P2P connection where peers are on different servers (federated).
    ExternalGroupPeer {
        /// This client's session CID
        session_cid: u64,
        /// The interserver connection identifier
        interserver_cid: u64,
        /// The peer's CID on their home server
        peer_cid: u64,
    },
}

impl PeerConnectionType {
    /// Returns the originating session CID.
    #[inline]
    pub fn get_original_session_cid(&self) -> u64 {
        match self {
            PeerConnectionType::LocalGroupPeer { session_cid, .. } => *session_cid,
            PeerConnectionType::ExternalGroupPeer { session_cid, .. } => *session_cid,
        }
    }

    /// Returns the target peer CID.
    #[inline]
    pub fn get_original_target_cid(&self) -> u64 {
        match self {
            PeerConnectionType::LocalGroupPeer { peer_cid, .. } => *peer_cid,
            PeerConnectionType::ExternalGroupPeer { peer_cid, .. } => *peer_cid,
        }
    }

    /// Returns a reversed connection (swapping session_cid and peer_cid).
    pub fn reverse(&self) -> PeerConnectionType {
        match self {
            PeerConnectionType::LocalGroupPeer {
                session_cid,
                peer_cid,
            } => PeerConnectionType::LocalGroupPeer {
                session_cid: *peer_cid,
                peer_cid: *session_cid,
            },
            PeerConnectionType::ExternalGroupPeer {
                session_cid,
                interserver_cid,
                peer_cid,
            } => PeerConnectionType::ExternalGroupPeer {
                session_cid: *peer_cid,
                interserver_cid: *interserver_cid,
                peer_cid: *session_cid,
            },
        }
    }

    /// Converts to a VirtualConnectionType.
    pub fn as_virtual_connection(self) -> VirtualConnectionType {
        match self {
            PeerConnectionType::LocalGroupPeer {
                session_cid,
                peer_cid,
            } => VirtualConnectionType::LocalGroupPeer {
                session_cid,
                peer_cid,
            },
            PeerConnectionType::ExternalGroupPeer {
                session_cid,
                interserver_cid,
                peer_cid,
            } => VirtualConnectionType::ExternalGroupPeer {
                session_cid,
                interserver_cid,
                peer_cid,
            },
        }
    }
}

impl Display for PeerConnectionType {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            PeerConnectionType::LocalGroupPeer {
                session_cid,
                peer_cid,
            } => {
                write!(f, "hLAN {session_cid} <-> {peer_cid}")
            }
            PeerConnectionType::ExternalGroupPeer {
                session_cid,
                interserver_cid,
                peer_cid,
            } => {
                write!(f, "hWAN {session_cid} <-> {interserver_cid} <-> {peer_cid}")
            }
        }
    }
}

/// Unified type representing all possible virtual connections.
///
/// This type is used throughout the protocol for packet routing and connection
/// management. It covers both C2S and P2P connection scenarios.
///
/// # Variants
///
/// ## C2S Connections
/// - `LocalGroupServer`: Client connected to their home server
/// - `ExternalGroupServer`: Client connected through federated network (future)
///
/// ## P2P Connections
/// - `LocalGroupPeer`: P2P where both peers share the same server
/// - `ExternalGroupPeer`: P2P across federated servers (future)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "typescript", derive(TS))]
#[cfg_attr(feature = "typescript", ts(export))]
pub enum VirtualConnectionType {
    /// P2P connection on the same server.
    LocalGroupPeer {
        /// This client's session CID
        session_cid: u64,
        /// The peer's CID
        peer_cid: u64,
    },
    /// P2P connection across federated servers.
    ExternalGroupPeer {
        /// This client's session CID
        session_cid: u64,
        /// The interserver connection identifier
        interserver_cid: u64,
        /// The peer's CID on their home server
        peer_cid: u64,
    },
    /// Standard client-to-server connection.
    LocalGroupServer {
        /// The session CID
        session_cid: u64,
    },
    /// Client-to-server through federated network.
    ExternalGroupServer {
        /// This client's session CID
        session_cid: u64,
        /// The interserver connection identifier
        interserver_cid: u64,
    },
}

/// Alias for VirtualConnectionType (for readability in target contexts).
pub type VirtualTargetType = VirtualConnectionType;

/// Constant for C2S identity (target_cid = 0 means server).
pub const C2S_IDENTITY_CID: u64 = 0;

impl VirtualConnectionType {
    /// Serializes to bytes.
    pub fn serialize(&self) -> Vec<u8> {
        bincode::serialize(self).unwrap()
    }

    /// Deserializes from bytes.
    pub fn deserialize_from<'a, T: AsRef<[u8]> + 'a>(this: T) -> Option<Self> {
        citadel_io::decode::deserialize(this.as_ref()).ok()
    }

    /// Gets the target CID, agnostic to connection type.
    pub fn get_target_cid(&self) -> u64 {
        match self {
            VirtualConnectionType::LocalGroupServer { .. } => C2S_IDENTITY_CID,
            VirtualConnectionType::LocalGroupPeer { peer_cid, .. } => *peer_cid,
            VirtualConnectionType::ExternalGroupPeer { peer_cid, .. } => *peer_cid,
            VirtualConnectionType::ExternalGroupServer {
                interserver_cid, ..
            } => *interserver_cid,
        }
    }

    /// Gets the session CID.
    pub fn get_session_cid(&self) -> u64 {
        match self {
            VirtualConnectionType::LocalGroupServer { session_cid } => *session_cid,
            VirtualConnectionType::LocalGroupPeer { session_cid, .. } => *session_cid,
            VirtualConnectionType::ExternalGroupPeer { session_cid, .. } => *session_cid,
            VirtualConnectionType::ExternalGroupServer { session_cid, .. } => *session_cid,
        }
    }

    /// Returns true if this is a C2S connection.
    pub fn is_server_connection(&self) -> bool {
        matches!(
            self,
            VirtualConnectionType::LocalGroupServer { .. }
                | VirtualConnectionType::ExternalGroupServer { .. }
        )
    }

    /// Returns true if this is a P2P connection.
    pub fn is_peer_connection(&self) -> bool {
        matches!(
            self,
            VirtualConnectionType::LocalGroupPeer { .. }
                | VirtualConnectionType::ExternalGroupPeer { .. }
        )
    }

    /// Attempts to convert to a PeerConnectionType.
    pub fn try_as_peer_connection(&self) -> Option<PeerConnectionType> {
        match self {
            VirtualConnectionType::LocalGroupPeer {
                session_cid,
                peer_cid,
            } => Some(PeerConnectionType::LocalGroupPeer {
                session_cid: *session_cid,
                peer_cid: *peer_cid,
            }),
            VirtualConnectionType::ExternalGroupPeer {
                session_cid,
                interserver_cid,
                peer_cid,
            } => Some(PeerConnectionType::ExternalGroupPeer {
                session_cid: *session_cid,
                interserver_cid: *interserver_cid,
                peer_cid: *peer_cid,
            }),
            _ => None,
        }
    }

    /// Attempts to convert to a ClientConnectionType.
    pub fn try_as_client_connection(&self) -> Option<ClientConnectionType> {
        match self {
            VirtualConnectionType::LocalGroupServer { session_cid } => {
                Some(ClientConnectionType::Server {
                    session_cid: *session_cid,
                })
            }
            VirtualConnectionType::ExternalGroupServer {
                session_cid,
                interserver_cid,
            } => Some(ClientConnectionType::Extended {
                session_cid: *session_cid,
                interserver_cid: *interserver_cid,
            }),
            _ => None,
        }
    }

    /// Returns true if this is a local group connection (same server).
    pub fn is_local_group(&self) -> bool {
        matches!(
            self,
            VirtualConnectionType::LocalGroupPeer { .. }
                | VirtualConnectionType::LocalGroupServer { .. }
        )
    }

    /// Returns true if this is an external group connection (federated).
    pub fn is_external_group(&self) -> bool {
        !self.is_local_group()
    }

    /// Sets the target CID (for P2P connections only).
    pub fn set_target_cid(&mut self, target_cid: u64) {
        match self {
            VirtualConnectionType::LocalGroupPeer { peer_cid, .. }
            | VirtualConnectionType::ExternalGroupPeer { peer_cid, .. } => *peer_cid = target_cid,
            _ => {}
        }
    }

    /// Sets the session CID.
    pub fn set_session_cid(&mut self, cid: u64) {
        match self {
            VirtualConnectionType::LocalGroupPeer { session_cid, .. }
            | VirtualConnectionType::ExternalGroupPeer { session_cid, .. }
            | VirtualConnectionType::LocalGroupServer { session_cid }
            | VirtualConnectionType::ExternalGroupServer { session_cid, .. } => *session_cid = cid,
        }
    }
}

impl Display for VirtualConnectionType {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            VirtualConnectionType::LocalGroupServer { session_cid } => {
                write!(f, "C2S Local (cid={session_cid})")
            }
            VirtualConnectionType::LocalGroupPeer {
                session_cid,
                peer_cid,
            } => {
                write!(f, "P2P Local ({session_cid} -> {peer_cid})")
            }
            VirtualConnectionType::ExternalGroupPeer {
                session_cid,
                interserver_cid,
                peer_cid,
            } => {
                write!(
                    f,
                    "P2P External ({session_cid} -> {interserver_cid} -> {peer_cid})"
                )
            }
            VirtualConnectionType::ExternalGroupServer {
                session_cid,
                interserver_cid,
            } => {
                write!(f, "C2S External ({session_cid} -> {interserver_cid})")
            }
        }
    }
}

impl From<PeerConnectionType> for VirtualConnectionType {
    fn from(peer: PeerConnectionType) -> Self {
        peer.as_virtual_connection()
    }
}

impl From<ClientConnectionType> for VirtualConnectionType {
    fn from(client: ClientConnectionType) -> Self {
        match client {
            ClientConnectionType::Server { session_cid } => {
                VirtualConnectionType::LocalGroupServer { session_cid }
            }
            ClientConnectionType::Extended {
                session_cid,
                interserver_cid,
            } => VirtualConnectionType::ExternalGroupServer {
                session_cid,
                interserver_cid,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_path_parse_root_child_depth() {
        assert_eq!(CommandPath::root().depth(), 0);
        let p = CommandPath::parse("/HQ/Bn1/Co-A");
        assert_eq!(p.0, vec!["HQ", "Bn1", "Co-A"]);
        assert_eq!(p.depth(), 3);
        // leading/trailing/double slashes and empties are ignored
        assert_eq!(CommandPath::parse("///HQ//Bn1/").0, vec!["HQ", "Bn1"]);
        assert_eq!(CommandPath::parse("").depth(), 0);
        let c = CommandPath::parse("/HQ").child("Bn1");
        assert_eq!(c.0, vec!["HQ", "Bn1"]);
    }

    #[test]
    fn command_path_is_ancestor_of() {
        let root = CommandPath::root();
        let hq = CommandPath::parse("/HQ");
        let bn1 = CommandPath::parse("/HQ/Bn1");
        let coa = CommandPath::parse("/HQ/Bn1/Co-A");
        let cob = CommandPath::parse("/HQ/Bn1/Co-B");
        // reflexive + prefix chain
        assert!(hq.is_ancestor_of(&hq));
        assert!(root.is_ancestor_of(&coa));
        assert!(hq.is_ancestor_of(&bn1));
        assert!(bn1.is_ancestor_of(&coa));
        // not upward, not across
        assert!(!coa.is_ancestor_of(&bn1));
        assert!(!coa.is_ancestor_of(&cob));
        assert!(!cob.is_ancestor_of(&coa));
    }

    #[test]
    fn virtual_connection_type_accessors_and_predicates() {
        let server = VirtualConnectionType::LocalGroupServer { session_cid: 7 };
        let peer = VirtualConnectionType::LocalGroupPeer {
            session_cid: 7,
            peer_cid: 9,
        };
        let ext_peer = VirtualConnectionType::ExternalGroupPeer {
            session_cid: 1,
            interserver_cid: 2,
            peer_cid: 3,
        };
        let ext_server = VirtualConnectionType::ExternalGroupServer {
            session_cid: 4,
            interserver_cid: 5,
        };

        assert_eq!(server.get_target_cid(), C2S_IDENTITY_CID);
        assert_eq!(server.get_session_cid(), 7);
        assert_eq!(peer.get_target_cid(), 9);
        assert_eq!(ext_peer.get_target_cid(), 3);
        assert_eq!(ext_server.get_target_cid(), 5);
        assert_eq!(ext_peer.get_session_cid(), 1);

        assert!(server.is_server_connection() && !server.is_peer_connection());
        assert!(peer.is_peer_connection() && !peer.is_server_connection());
        assert!(server.is_local_group() && !server.is_external_group());
        assert!(ext_peer.is_external_group() && !ext_peer.is_local_group());

        assert!(peer.try_as_peer_connection().is_some());
        assert!(server.try_as_peer_connection().is_none());
        assert!(server.try_as_client_connection().is_some());
        assert!(peer.try_as_client_connection().is_none());
    }

    #[test]
    fn virtual_connection_type_mutators_and_roundtrip() {
        let mut peer = VirtualConnectionType::LocalGroupPeer {
            session_cid: 7,
            peer_cid: 9,
        };
        peer.set_target_cid(42);
        peer.set_session_cid(11);
        assert_eq!(peer.get_target_cid(), 42);
        assert_eq!(peer.get_session_cid(), 11);

        // set_target_cid is a no-op on server connections
        let mut server = VirtualConnectionType::LocalGroupServer { session_cid: 1 };
        server.set_target_cid(99);
        assert_eq!(server.get_target_cid(), C2S_IDENTITY_CID);
        server.set_session_cid(2);
        assert_eq!(server.get_session_cid(), 2);

        let bytes = peer.serialize();
        assert_eq!(VirtualConnectionType::deserialize_from(&bytes), Some(peer));
        assert!(VirtualConnectionType::deserialize_from([0xFFu8; 1]).is_none());
        // Display does not panic for any variant
        let _ = format!("{server}{peer}");
    }

    #[test]
    fn peer_connection_type_reverse_and_convert() {
        let local = PeerConnectionType::LocalGroupPeer {
            session_cid: 1,
            peer_cid: 2,
        };
        assert_eq!(local.get_original_session_cid(), 1);
        assert_eq!(local.get_original_target_cid(), 2);
        let rev = local.reverse();
        assert_eq!(rev.get_original_session_cid(), 2);
        assert_eq!(rev.get_original_target_cid(), 1);

        let ext = PeerConnectionType::ExternalGroupPeer {
            session_cid: 1,
            interserver_cid: 5,
            peer_cid: 2,
        };
        assert_eq!(ext.reverse().get_original_session_cid(), 2);

        // round-trip through VirtualConnectionType conversions
        let v: VirtualConnectionType = local.into();
        assert_eq!(v.try_as_peer_connection(), Some(local));
        assert_eq!(VirtualConnectionType::from(ext).get_target_cid(), 2);
        let _ = format!("{local}{ext}");
    }

    #[test]
    fn client_connection_type_accessors() {
        let server = ClientConnectionType::Server { session_cid: 8 };
        let ext = ClientConnectionType::Extended {
            session_cid: 8,
            interserver_cid: 3,
        };
        assert_eq!(server.session_cid(), 8);
        assert_eq!(server.interserver_cid(), None);
        assert_eq!(ext.interserver_cid(), Some(3));
        // From<ClientConnectionType> mapping
        assert_eq!(
            VirtualConnectionType::from(server),
            VirtualConnectionType::LocalGroupServer { session_cid: 8 }
        );
        assert!(matches!(
            VirtualConnectionType::from(ext),
            VirtualConnectionType::ExternalGroupServer { .. }
        ));
        let _ = format!("{server}{ext}");
    }

    #[test]
    fn object_transfer_status_predicates_and_display() {
        assert!(ObjectTransferStatus::TransferTick(1, 2, 3.0).is_tick_type());
        assert!(ObjectTransferStatus::ReceptionTick(1, 2, 3.0).is_tick_type());
        assert!(!ObjectTransferStatus::TransferBeginning.is_tick_type());
        assert!(ObjectTransferStatus::TransferComplete.is_finished_type());
        assert!(ObjectTransferStatus::ReceptionComplete.is_finished_type());
        assert!(ObjectTransferStatus::Fail("x".into()).is_finished_type());
        let failed = ObjectTransferStatus::Failed(TransferFailure {
            code: 1,
            message: "x".into(),
        });
        assert!(failed.is_finished_type());
        assert!(!failed.is_tick_type());
        assert!(!ObjectTransferStatus::TransferBeginning.is_finished_type());
        for s in [
            ObjectTransferStatus::TransferBeginning,
            ObjectTransferStatus::TransferTick(1, 4, 2.5),
            ObjectTransferStatus::ReceptionTick(2, 4, 1.0),
            ObjectTransferStatus::TransferComplete,
            ObjectTransferStatus::ReceptionComplete,
            ObjectTransferStatus::Fail("boom".into()),
            ObjectTransferStatus::Failed(TransferFailure {
                code: 1,
                message: "boom".into(),
            }),
        ] {
            assert!(!format!("{s}").is_empty());
        }
    }

    #[test]
    fn virtual_object_metadata_roundtrip_and_security_level() {
        let file = VirtualObjectMetadata {
            name: "f".into(),
            date_created: "now".into(),
            author: "a".into(),
            plaintext_length: 10,
            group_count: 1,
            object_id: ObjectId::zero(),
            cid: 5,
            transfer_type: TransferType::FileTransfer,
        };
        let bytes = file.serialize();
        let back = VirtualObjectMetadata::deserialize_from(&bytes).unwrap();
        assert_eq!(back.cid, 5);
        assert!(file.get_security_level().is_none());

        let revfs = VirtualObjectMetadata {
            transfer_type: TransferType::RemoteEncryptedVirtualFilesystem {
                virtual_path: PathBuf::from("/v"),
                security_level: SecurityLevel::High,
            },
            ..file
        };
        assert!(matches!(
            revfs.get_security_level(),
            Some(SecurityLevel::High)
        ));
        assert!(VirtualObjectMetadata::deserialize_from([0u8; 1]).is_none());
    }

    #[test]
    fn object_id_and_message_group_key_helpers() {
        assert_eq!(ObjectId::zero().0, 0);
        assert_eq!(ObjectId::from(42u128).0, 42);
        assert_ne!(ObjectId::random(), ObjectId::random());
        assert_eq!(format!("{}", ObjectId::from(7u128)), "7");

        let key = MessageGroupKey::new(3, 99);
        assert_eq!(key.cid, 3);
        assert_eq!(key.mgid, 99);
        assert!(!format!("{key}").is_empty());
        assert!(!format!("{key:?}").is_empty());
    }

    #[test]
    fn udp_mode_and_defaults() {
        assert_eq!(UdpMode::default(), UdpMode::Disabled);
        assert!(!UdpMode::variants().is_empty());
        assert_eq!(GroupHierarchyMode::default(), GroupHierarchyMode::Flat);
        assert_eq!(
            MessageGroupOptions::default().group_type,
            GroupType::Private
        );
    }
}
