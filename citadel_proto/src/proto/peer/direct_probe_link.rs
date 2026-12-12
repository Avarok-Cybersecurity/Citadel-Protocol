//! The direct-route probe on the wire ([`direct_probe`](super::direct_probe) decides; this
//! carries).
//!
//! A probe and its answer are `primary::HOLE_PUNCH` packets (aux `path_probe::PROBE` /
//! `PROBE_ACK`) carrying a nonce and the certificates their sender sees ([`RouteProof`]), sealed
//! under the peer session's ratchet: only the peer can make one this node accepts, and the
//! anti-replay window refuses a copy. A probe goes out
//! over the direct route under test, never the relay, and is answered over the answering node's
//! direct route to the same peer (a WebRTC pair has one), so an answer proves the route both
//! ways.

use crate::proto::outbound_sender::OutboundPrimaryStreamSender;
use crate::proto::packet::packet_flags::cmd::aux::path_probe;
use crate::proto::peer::webrtc_path::proof::RouteProof;
use crate::proto::state_container::StateContainerInner;
use bytes::BytesMut;
use citadel_crypt::ratchets::Ratchet;
use citadel_io::tokio::sync::mpsc::UnboundedSender;
use citadel_types::crypto::SecurityLevel;

/// A direct route under probe (a candidate, or promoted): where its probes and answers go out,
/// and where answers to its own probes are delivered.
pub(crate) struct DirectProbeLink {
    pub(crate) route_id: u64,
    pub(crate) stream: OutboundPrimaryStreamSender,
    pub(crate) answers: UnboundedSender<u64>,
    pub(crate) security_level: SecurityLevel,
    pub(crate) proof: RouteProof,
}

/// A probe (`answer == false`) or an answer with this `payload`, sealed for `peer_cid`.
pub(crate) fn seal<R: Ratchet>(
    ratchet: &R,
    answer: bool,
    payload: &[u8],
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
        payload,
        security_level,
        peer_cid,
    )
    .inspect_err(|err| log::error!(target: "citadel", "Could not seal a direct-route probe: {err}"))
    .ok()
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
    seal(
        &ratchet,
        false,
        &link.proof.payload(nonce),
        link.security_level,
        peer_cid,
    )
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
    let Some((link, ratchet)) = link_and_ratchet(state, peer_cid) else {
        log::trace!(target: "citadel", "Dropping a direct-route probe from {peer_cid}: no direct route under probe");
        return;
    };
    let is_answer = cmd_aux == path_probe::PROBE_ACK;
    let read = match is_answer {
        true => link.proof.answer(payload),
        false => link.proof.probe(payload),
    };
    let nonce = match read {
        Ok(nonce) => nonce,
        Err(refused) => {
            log::warn!(target: "citadel", "Refusing a direct-route probe from {peer_cid} ({refused:?}); the route will not carry traffic");
            return;
        }
    };
    if is_answer {
        let _ = link.answers.send(nonce);
        return;
    }
    let payload = link.proof.payload(nonce);
    if let Some(answer) = seal(&ratchet, true, &payload, link.security_level, peer_cid) {
        let _ = link.stream.unbounded_send(answer);
    }
}

/// The route `route_id` to `peer_cid` is no longer under probe.
pub(crate) fn forget<R: Ratchet>(state: &mut StateContainerInner<R>, peer_cid: u64, route_id: u64) {
    let endpoint = state
        .active_virtual_connections
        .get_mut(&peer_cid)
        .and_then(|vconn| vconn.endpoint_container.as_mut());
    if let Some(endpoint) = endpoint {
        if endpoint
            .direct_probe
            .as_ref()
            .is_some_and(|link| link.route_id == route_id)
        {
            endpoint.direct_probe = None;
        }
    }
}

#[cfg(test)]
#[path = "direct_probe_link_tests.rs"]
mod tests;
