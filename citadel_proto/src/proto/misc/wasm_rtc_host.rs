//! Who owns a browser node's WebRTC objects.
//!
//! The P2P hole punch (`wasm_p2p_signaling.rs`) and the streams it yields speak only to an
//! [`RtcHost`]; none of them touch `RTCPeerConnection` themselves. That separation is what lets
//! a node run where the browser offers no WebRTC: in a dedicated Worker, `RTCPeerConnection`
//! does not exist, so the in-page agent's host forwards each call to the page that owns the
//! worker, and the page holds the connection on its behalf.
//!
//! Two hosts ship here: [`PageRtcHost`](super::wasm_rtc::PageRtcHost), which holds the
//! connection in this realm (a page, or any realm with `RTCPeerConnection`), and
//! [`NoRtcHost`], which has none, so every direct attempt fails and the peer stays on the
//! server relay. Which one a node uses is its `WasmClientConfig::rtc_host`.

use std::io;
use std::rc::Rc;

use citadel_io::tokio::sync::mpsc::UnboundedReceiver;
use futures::future::LocalBoxFuture;

pub use super::wasm_io::IceServerConfig;
pub use crate::proto::peer::peer_crypt::IceCandidateData;

/// One side of the SDP exchange: the description and every ICE candidate gathered for it.
#[derive(Clone, Debug)]
pub struct SessionDescription {
    pub sdp: String,
    pub ice_candidates: Vec<IceCandidateData>,
}

/// Which end of the exchange a peer connection is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RtcRole {
    /// Creates the reliable channel and the offer.
    Initiator,
    /// Answers the offer and accepts the initiator's reliable channel.
    Responder,
}

/// What a peer connection is opened with.
#[derive(Clone, Debug)]
pub struct RtcPeerSpec {
    pub ice_servers: Vec<IceServerConfig>,
    pub role: RtcRole,
    /// Whether the unordered, zero-retransmit channel that backs the UDP subsystem is opened
    /// beside the reliable one (pre-negotiated on both ends, so both create it).
    pub unreliable: bool,
}

/// The two channels a peer connection carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RtcChannelKind {
    /// Ordered and reliable: the P2P primary stream.
    Reliable,
    /// Unordered, no retransmits: the UDP subsystem's datagrams.
    Unreliable,
}

/// What a channel reports after it opened.
#[derive(Debug, PartialEq, Eq)]
pub enum RtcChannelEvent {
    /// One message, exactly as the remote end sent it.
    Message(Vec<u8>),
    /// The channel failed; nothing more will arrive.
    Error(String),
    /// The channel closed; nothing more will arrive.
    Closed,
}

/// The sending half of an open channel. Dropping the last handle closes the channel.
pub trait RtcChannelSender {
    /// Sends one message. Fails once the channel is closed.
    fn send(&self, bytes: &[u8]) -> io::Result<()>;
    /// Closes the channel; the remote end sees it close.
    fn close(&self);
}

/// An open channel: its sender and the events it reports.
pub struct RtcChannel {
    pub sender: Rc<dyn RtcChannelSender>,
    pub events: UnboundedReceiver<RtcChannelEvent>,
}

/// Where a connected peer connection's traffic goes, from its selected candidate pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RtcRoute {
    /// Between the peers' own addresses.
    Direct,
    /// Through a TURN relay; `both` when each peer sends through one of its own.
    Relayed { both: bool },
}

/// One peer connection, held by a host. Dropping it (and every channel it opened) releases it.
pub trait RtcPeer {
    /// Initiator: the offer, with the candidates gathered for it.
    fn create_offer(&self) -> LocalBoxFuture<'_, io::Result<SessionDescription>>;
    /// Responder: applies the offer and returns the answer, with its candidates.
    fn accept_offer(
        &self,
        offer: SessionDescription,
    ) -> LocalBoxFuture<'_, io::Result<SessionDescription>>;
    /// Initiator: applies the responder's answer.
    fn apply_answer(&self, answer: SessionDescription) -> LocalBoxFuture<'_, io::Result<()>>;
    /// The channel of `kind`, once it is open. Fails if it never opens or was not asked for.
    fn open_channel(&self, kind: RtcChannelKind) -> LocalBoxFuture<'_, io::Result<RtcChannel>>;
    /// The route in use. Asked once a channel is open. A host that cannot tell fails, and the path
    /// is then reported as what the attempt allowed.
    fn route(&self) -> LocalBoxFuture<'_, io::Result<RtcRoute>> {
        Box::pin(std::future::ready(Err(unsupported(
            "this WebRTC host does not report its route",
        ))))
    }
}

/// Opens peer connections for a node (see the module documentation).
///
/// `Send + Sync` because the node's client configuration is; a host is only ever used on the
/// one thread a browser node runs on.
pub trait RtcHost: Send + Sync + 'static {
    fn create_peer(&self, spec: RtcPeerSpec) -> io::Result<Box<dyn RtcPeer>>;

    /// A peer connection that gathers relayed candidates only (`iceTransportPolicy: "relay"`), so
    /// the peer never learns this device's addresses. A host that does not offer it fails, and the
    /// peers stay on the server relay rather than connecting directly.
    fn create_relay_only_peer(&self, _spec: RtcPeerSpec) -> io::Result<Box<dyn RtcPeer>> {
        Err(unsupported(
            "this WebRTC host cannot keep a connection to relays only",
        ))
    }
}

fn unsupported(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, why)
}

/// A node with no WebRTC: every direct attempt fails at once, and peers stay on the relay.
pub struct NoRtcHost;

impl RtcHost for NoRtcHost {
    fn create_peer(&self, _spec: RtcPeerSpec) -> io::Result<Box<dyn RtcPeer>> {
        Err(unsupported(
            "this node has no WebRTC host; direct P2P is off and peers use the server relay",
        ))
    }
}
