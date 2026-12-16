//! UDP Internal Interface
//!
//! Provides the internal interface for UDP communication in the Citadel Protocol.
//! Trait definitions are available on all platforms. Concrete transports: QUIC unreliable
//! datagrams (`quic`), a hole-punched raw socket (`raw`) and an unordered WebRTC channel
//! (`webrtc`) on native; the browser's own WebRTC channel (`wasm`) there.

use crate::error::NetworkError;
use crate::macros::ContextRequirements;
use bytes::{Bytes, BytesMut};
use citadel_wire::udp_traversal::hole_punched_socket::TargettedSocketAddr;
use futures::{Sink, Stream};
use std::net::SocketAddr;

// ── Platform-independent trait definitions ──────────────────────────────

// `pub` (not `pub(crate)`): surfaced through `UdpSplittableTypes::into_split`, which is reachable via the
// public `PlatformOps` trait. A blanket-impl marker trait, so widening visibility is inert.
pub trait UdpSink: Sink<Bytes, Error = NetworkError> + Unpin + ContextRequirements {}
impl<T: Sink<Bytes, Error = NetworkError> + Unpin + ContextRequirements> UdpSink for T {}

pub trait UdpStream:
    Stream<Item = Result<(BytesMut, SocketAddr), std::io::Error>> + Unpin + ContextRequirements
{
}
impl<
        T: Stream<Item = Result<(BytesMut, SocketAddr), std::io::Error>> + Unpin + ContextRequirements,
    > UdpStream for T
{
}

/// An unordered, unreliable datagram transport — QUIC datagrams, a hole-punched UDP socket, a
/// WebRTC channel — split into the sender and the receiver two tasks own. The datagram
/// counterpart of [`CitadelStream`](super::citadel_stream::CitadelStream).
///
/// Both halves move buffers, not bytes: the sender takes the sealed datagram as `Bytes` and hands
/// that allocation to the transport, and the receiver yields each datagram in a buffer of its
/// own, which the session decrypts in place.
pub trait DatagramCitadelSocket: ContextRequirements {
    type Sender: UdpSink;
    type Receiver: UdpStream;

    fn into_split(self) -> (Self::Sender, Self::Receiver);
    fn local_addr(&self) -> std::io::Result<SocketAddr>;
    /// Where datagrams go and come from.
    fn peer_addr(&self) -> TargettedSocketAddr;
    /// The transport's hard per-datagram ceiling: header, AEAD trailer and payload.
    fn max_datagram_len(&self) -> Result<usize, NetworkError>;
    /// Whether the session must keep the path open itself (QUIC and ICE keep their own).
    fn needs_manual_ka(&self) -> bool;
}

#[cfg(not(target_family = "wasm"))]
mod native;
#[cfg(not(target_family = "wasm"))]
mod quic;
#[cfg(not(target_family = "wasm"))]
mod raw;
#[cfg(target_family = "wasm")]
mod wasm;
#[cfg(not(target_family = "wasm"))]
mod webrtc;

#[cfg(not(target_family = "wasm"))]
pub(crate) use native::*;
#[cfg(not(target_family = "wasm"))]
pub use quic::QuicUdpSocketConnector;
#[cfg(not(target_family = "wasm"))]
pub use raw::RawUdpSocketConnector;
#[cfg(not(target_family = "wasm"))]
pub use webrtc::RtcDatagrams;

#[cfg(target_family = "wasm")]
pub(crate) use wasm::*;

#[cfg(all(test, not(target_family = "wasm")))]
mod conformance_tests;
