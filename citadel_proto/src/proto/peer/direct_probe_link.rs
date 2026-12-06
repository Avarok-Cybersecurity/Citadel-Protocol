//! The direct-route probe on the wire ([`direct_probe`](super::direct_probe) decides; this
//! carries).
//!
//! A probe and its answer are `primary::HOLE_PUNCH` packets (aux `path_probe::PROBE` /
//! `PROBE_ACK`) carrying an 8-byte nonce, sealed under the peer session's ratchet: only the peer
//! can make one this node accepts, and the anti-replay window refuses a copy. A probe goes out
//! over the direct route under test, never the relay, and is answered over the answering node's
//! direct route to the same peer (a WebRTC pair has one), so an answer proves the route both
//! ways.

use crate::proto::outbound_sender::OutboundPrimaryStreamSender;
use crate::proto::packet::packet_flags::cmd::aux::path_probe;
use crate::proto::state_container::StateContainerInner;
use bytes::BytesMut;
use citadel_crypt::ratchets::Ratchet;
use citadel_io::tokio::sync::mpsc::UnboundedSender;
use citadel_types::crypto::SecurityLevel;

/// A direct route under probe (a candidate, or promoted): where its probes and answers go out,
/// and where answers to its own probes are delivered.
pub(crate) struct DirectProbeLink {
    // Only the WebRTC route (wasm) is probed so far; a native route never sends a probe of its
    // own, though it answers one.
    #[cfg_attr(not(target_family = "wasm"), allow(dead_code))]
    pub(crate) route_id: u64,
    pub(crate) stream: OutboundPrimaryStreamSender,
    pub(crate) answers: UnboundedSender<u64>,
    pub(crate) security_level: SecurityLevel,
}

/// A probe (`answer == false`) or an answer carrying `nonce`, sealed for `peer_cid`.
pub(crate) fn seal<R: Ratchet>(
    ratchet: &R,
    answer: bool,
    nonce: u64,
    security_level: SecurityLevel,
    peer_cid: u64,
) -> Option<BytesMut> {
    let aux = if answer {
        path_probe::PROBE_ACK
    } else {
        path_probe::PROBE
    };
    crate::proto::packet_crafter::hole_punch::seal_with_aux(
        ratchet,
        aux,
        &nonce.to_be_bytes(),
        security_level,
        peer_cid,
    )
    .inspect_err(|err| log::error!(target: "citadel", "Could not seal a direct-route probe: {err}"))
    .ok()
}

/// The nonce of a validated probe payload.
pub(crate) fn nonce_of(payload: &[u8]) -> Option<u64> {
    Some(u64::from_be_bytes(payload.try_into().ok()?))
}

/// Whether `cmd_aux` is a probe or an answer.
pub(crate) fn is_probe(cmd_aux: u8) -> bool {
    matches!(cmd_aux, path_probe::PROBE | path_probe::PROBE_ACK)
}

fn link_and_ratchet<R: Ratchet>(
    state: &StateContainerInner<R>,
    peer_cid: u64,
) -> Option<(&DirectProbeLink, R)> {
    let vconn = state.active_virtual_connections.get(&peer_cid)?;
    let link = vconn.endpoint_container.as_ref()?.direct_probe.as_ref()?;
    Some((link, vconn.get_endpoint_ratchet(None)?))
}

/// Sends the probe `nonce` over the direct route `route_id` to `peer_cid`. False when that route
/// is no longer the one under probe, or the packet could not go out.
#[cfg(target_family = "wasm")]
pub(crate) fn send_probe<R: Ratchet>(
    state: &StateContainerInner<R>,
    peer_cid: u64,
    route_id: u64,
    nonce: u64,
) -> bool {
    let Some((link, ratchet)) = link_and_ratchet(state, peer_cid) else {
        return false;
    };
    if link.route_id != route_id {
        return false;
    }
    seal(&ratchet, false, nonce, link.security_level, peer_cid)
        .is_some_and(|packet| link.stream.unbounded_send(packet).is_ok())
}

/// A validated probe or answer from `peer_cid`: a probe is answered over this node's direct
/// route to the peer; an answer is handed to that route's prober. Without a direct route under
/// probe there is nothing to answer with, or for; the packet is dropped.
pub(crate) fn on_packet<R: Ratchet>(
    state: &StateContainerInner<R>,
    peer_cid: u64,
    cmd_aux: u8,
    payload: &[u8],
) {
    let Some(nonce) = nonce_of(payload) else {
        log::warn!(target: "citadel", "Dropping a direct-route probe from {peer_cid}: {} bytes, not a nonce", payload.len());
        return;
    };
    let Some((link, ratchet)) = link_and_ratchet(state, peer_cid) else {
        log::trace!(target: "citadel", "Dropping a direct-route probe from {peer_cid}: no direct route under probe");
        return;
    };
    if cmd_aux == path_probe::PROBE_ACK {
        let _ = link.answers.send(nonce);
        return;
    }
    if let Some(answer) = seal(&ratchet, true, nonce, link.security_level, peer_cid) {
        let _ = link.stream.unbounded_send(answer);
    }
}

#[cfg(test)]
#[path = "direct_probe_link_tests.rs"]
mod tests;
