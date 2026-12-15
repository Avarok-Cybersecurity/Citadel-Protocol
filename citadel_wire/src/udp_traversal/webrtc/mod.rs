//! The WebRTC peer connection of a native node, for P2P with a browser.
//!
//! A browser can open no UDP socket and speaks no QUIC, so a native node meets it on WebRTC: ICE
//! finds the path, DTLS protects the hop, and SCTP carries the two data channels of [`channel`].
//! What travels in them is sealed by the peers' own session first, so neither this connection nor
//! a relay it crosses is trusted with content.
//!
//! [`RtcPeer::open`] gathers, the two descriptions are exchanged by the caller, and the
//! [`RtcLink`] that comes out yields the channels. [`connection`] holds the protocol and does no
//! I/O; [`paths`] owns the sockets and the relay; [`driver`] joins them.

mod addresses;
mod channel;
mod connection;
mod connection_send;
mod driver;
mod early;
mod gather;
mod limits;
mod paths;
mod peer;
mod route;
mod send_window;

pub use addresses::{local_ips, local_ips_from, AddressSource, InterfaceAddr, SystemAddresses};
pub use channel::RtcChannel;
pub use gather::{RelaySource, RtcReach};
pub use peer::{RtcLink, RtcPeer, RtcPeerSpec};
