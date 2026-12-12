//! One end of a WebRTC peer connection, as the path code drives it.

use std::future::Future;
use std::io;

use citadel_io::tokio::io::{AsyncRead, AsyncWrite};
use citadel_wire::udp_traversal::webrtc_types::{Fingerprints, RtcRole, RtcRoute};

use crate::macros::{ContextRequirements, LocalContextRequirements};
use crate::proto::misc::udp_internal_interface::UdpSplittableTypes;
use crate::proto::peer::peer_crypt::IceCandidateData;

/// The most one message of the reliable channel carries. SCTP sends a message whole before the
/// next one on any channel, so a large one holds up the datagrams beside it: 16 KiB is 130 ms at
/// 1 Mbit/s.
pub(crate) const RELIABLE_MESSAGE_LEN: usize = 16 * 1024;
/// The most one datagram carries.
pub(crate) const DATAGRAM_LEN: usize = u16::MAX as usize;

/// One side of the SDP exchange: the description and every ICE candidate gathered for it.
#[derive(Clone, Debug)]
pub struct SessionDescription {
    pub sdp: String,
    pub ice_candidates: Vec<IceCandidateData>,
}

/// What an end is opened with.
#[derive(Clone, Copy, Debug)]
pub(crate) struct EndSpec {
    pub(crate) role: RtcRole,
    /// Whether the channel for datagrams is opened beside the reliable one.
    pub(crate) unreliable: bool,
}

/// One end: a browser's `RTCPeerConnection`, or a native node's `webrtc::RtcPeer`.
pub(crate) trait WebRtcEnd: Sized + ContextRequirements {
    type Stream: AsyncRead + AsyncWrite + Unpin + ContextRequirements;

    /// Initiator: the offer.
    fn create_offer(
        &mut self,
    ) -> impl Future<Output = io::Result<SessionDescription>> + LocalContextRequirements<'_>;
    /// Responder: the answer to `offer`.
    fn accept_offer(
        &mut self,
        offer: SessionDescription,
    ) -> impl Future<Output = io::Result<SessionDescription>> + LocalContextRequirements<'_>;
    /// Initiator: the responder's answer.
    fn apply_answer(
        &mut self,
        answer: SessionDescription,
    ) -> impl Future<Output = io::Result<()>> + LocalContextRequirements<'_>;
    /// The reliable channel, once open.
    fn open_stream(
        &mut self,
    ) -> impl Future<Output = io::Result<Self::Stream>> + LocalContextRequirements<'_>;
    /// The channel for datagrams, once open.
    fn open_datagrams(
        &mut self,
    ) -> impl Future<Output = io::Result<UdpSplittableTypes>> + LocalContextRequirements<'_>;
    /// The route in use. Asked once a channel is open.
    fn route(
        &mut self,
    ) -> impl Future<Output = io::Result<RtcRoute>> + LocalContextRequirements<'_>;
}

/// A connected end: its channels, the route under them, and the certificates their DTLS is
/// bound to.
pub(crate) struct OpenedPath<S> {
    pub(crate) stream: S,
    pub(crate) datagrams: Option<UdpSplittableTypes>,
    pub(crate) route: crate::proto::peer::p2p_path::P2pRoute,
    pub(crate) certificates: Fingerprints,
}
