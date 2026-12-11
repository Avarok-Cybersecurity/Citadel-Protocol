//! What both ends of a coordination endpoint (the C2S hole-punch endpoint and a P2P connection's
//! campaign endpoint) agree on: the netbeam wire they speak, and the topic of each operation that
//! one side may run while the other has moved on.

use crate::constants::{protocol_version_at_least, UNIQUE_LINK_MODE_TOPIC_SINCE};
use netbeam::sync::wire::{Topic, WireRevision};

/// The wire both ends of every coordination endpoint speak. Every node this node takes part with
/// speaks it (`version_gate`).
pub(crate) const COORDINATION_WIRE: WireRevision = WireRevision::Exchanged;

/// The readiness sync after a punch succeeded locally, which the peer makes only if its own
/// punch did.
#[cfg(not(target_family = "wasm"))]
pub(crate) const DIRECT_READY: Topic = Topic::new(0x5032_0001);
/// The relayed stage's signalling stream.
#[cfg(not(target_family = "wasm"))]
pub(crate) const TURN_SIGNALLING: Topic = Topic::new(0x5032_0002);
/// The rendezvous before a retry.
pub(crate) const RETRY_RENDEZVOUS: Topic = Topic::new(0x5032_0003);
/// Waiting, parked, for either side to re-arm the campaign.
pub(crate) const PARKED: Topic = Topic::new(0x5032_0004);
/// Waiting, on a direct route, for either side to lose it.
pub(crate) const PATH_LOST: Topic = Topic::new(0x5032_0005);
/// Each end's direct transports (`webrtc_path::transports`), once per pair.
pub(crate) const DIRECT_TRANSPORTS: Topic = Topic::new(0x5032_0006);
/// Both ends of a WebRTC attempt listen for the other's description.
pub(crate) const WEBRTC_READY: Topic = Topic::new(0x5032_0007);
/// Both ends wait for either to release the pair's TURN route (`link::p2p::release`).
#[cfg(not(target_family = "wasm"))]
pub(crate) const RELEASED: Topic = Topic::new(0x5032_0008);
/// The exchange of each end's link-manager mode, once per pair, before any path work
/// (`link::p2p::agree`).
pub(crate) const LINK_MODE: Topic = Topic::new(0x5032_0009);
/// [`LINK_MODE`] as a node before protocol 0.12.12 sends it: on [`PATH_LOST`]'s id, which it
/// shared by mistake. Kept only to meet such a node.
const LINK_MODE_SHARED_WITH_PATH_LOST: Topic = Topic::new(0x5032_0005);

/// The topic the link-mode exchange with a peer on `peer_protocol_version` uses.
pub(crate) fn link_mode_topic(peer_protocol_version: Option<u32>) -> Topic {
    if protocol_version_at_least(peer_protocol_version, UNIQUE_LINK_MODE_TOPIC_SINCE) {
        LINK_MODE
    } else {
        LINK_MODE_SHARED_WITH_PATH_LOST
    }
}

#[cfg(test)]
#[path = "coordination_tests.rs"]
mod tests;
