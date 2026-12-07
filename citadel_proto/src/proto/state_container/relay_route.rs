//! The routes a server relays a peer pair's traffic on.
//!
//! A server forges a pair's routes when the responder accepts a connect request, and marks them
//! inactive when either side ends the connection, or when either side refuses the exchange the
//! accept was for before one completed on them. Only a live forged route carries relayed packets
//! or a key exchange: that is the server's record that both peers consented to this pair.

use super::VirtualConnection;
use crate::proto::outbound_sender::OutboundPrimaryStreamSender;
use crate::proto::outbound_udp_sender::OutboundUdpSender;
use crate::proto::remote::Ticket;
use crate::proto::session_map::SessionKey;
use citadel_crypt::ratchets::Ratchet;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// What a server records of the accept that forged a pair's routes: its ticket, and whether a key
/// exchange has completed on the routes since. One record is shared by the pair's two routes.
#[derive(Clone, Debug)]
pub struct ForgedRoute {
    by: Ticket,
    completed: Arc<AtomicBool>,
}

impl ForgedRoute {
    /// The record for routes an accept on `ticket` forges over `previous`, the route there now.
    /// A live route keeps its record: the link or exchange on it is not this accept's.
    pub(crate) fn forged<R: Ratchet>(
        ticket: Ticket,
        previous: Option<&VirtualConnection<R>>,
    ) -> Self {
        previous
            .filter(|route| route.is_active.load(Ordering::SeqCst))
            .and_then(|route| route.forged.clone())
            .unwrap_or_else(|| ForgedRoute {
                by: ticket,
                completed: Arc::new(AtomicBool::new(false)),
            })
    }

    /// The ticket of the accept these routes were forged for.
    pub(crate) fn by(&self) -> Ticket {
        self.by
    }

    /// A key exchange reached its last stage on these routes.
    pub(crate) fn complete(&self) {
        self.completed.store(true, Ordering::SeqCst);
    }

    /// Whether `refused` refuses the exchange these routes were forged for, before any completed.
    fn refused_by(&self, refused: Ticket) -> bool {
        !self.completed.load(Ordering::SeqCst) && self.by == refused
    }
}

/// How an end that is already connected to the peer begins its refusal of a second accept
/// ("not starting a second exchange"): the one refusal that is never of the pair's link.
pub(crate) const ALREADY_CONNECTED: &str = "Already connected to peer";

/// The refusal an end already connected to `peer_cid` gives a second accept.
pub(crate) fn already_connected(peer_cid: u64) -> String {
    format!("{ALREADY_CONNECTED} {peer_cid}")
}

/// Ends this session's live route to `peer_cid` if `refused` refuses the exchange it was forged
/// for and none has completed on it: the pair holds no link and no exchange, so a later dial is
/// not one over a live link. Never on a refusal whose `error` says the refusing end is already
/// connected to the peer: its link rides these routes (workspace #382, where such a refusal ended
/// a live channel's relay). Returns whether it ended.
pub(crate) fn end_refused_route<R: Ratchet>(
    routes: &HashMap<u64, VirtualConnection<R>>,
    peer_cid: u64,
    refused: Ticket,
    error: &str,
) -> bool {
    let Some(route) = routes.get(&peer_cid) else {
        return false;
    };
    let Some(forged) = route.forged.as_ref() else {
        return false;
    };
    let session_cid = route.connection_type.get_session_cid();
    if route.relay_route().is_none() || !forged.refused_by(refused) {
        return false;
    }
    if error.starts_with(ALREADY_CONNECTED) {
        log::info!(target: "citadel", "{session_cid} refused the accept on {refused} as already connected to {peer_cid}; the pair's routes are kept");
        return false;
    }
    log::info!(target: "citadel", "{session_cid} refused the exchange with {peer_cid} on {refused} before one completed; the pair's routes end");
    route.is_active.store(false, Ordering::SeqCst);
    true
}

/// Puts `route` in `routes` as the route to `peer_cid`, which a server forged. Over an existing
/// route it updates that route in place, keeping its `is_active`: replacing the entry dropped the
/// old route, and a route's drop marks its `is_active` ended. Returns whether one existed.
pub(crate) fn forge_route<R: Ratchet>(
    routes: &mut HashMap<u64, VirtualConnection<R>>,
    peer_cid: u64,
    mut route: VirtualConnection<R>,
) -> bool {
    let Some(existing) = routes.get_mut(&peer_cid) else {
        routes.insert(peer_cid, route);
        return false;
    };
    existing.connection_type = route.connection_type;
    existing.sender = route.sender.take();
    existing.peer_session_init_time = route.peer_session_init_time.take();
    existing.peer_device = route.peer_device.take();
    existing.forged = route.forged.take();
    existing.is_active.store(true, Ordering::SeqCst);
    true
}

impl<R: Ratchet> VirtualConnection<R> {
    /// The senders a server relays this pair's packets on: `None` unless the server forged the
    /// route and the connection is still live.
    pub(crate) fn relay_route(
        &self,
    ) -> Option<&(Option<OutboundUdpSender>, OutboundPrimaryStreamSender)> {
        if !self.is_active.load(Ordering::SeqCst) {
            return None;
        }
        self.sender.as_ref()
    }
}

/// The session at the other end of the route to `peer_cid`, if the server forged one: the
/// device a relayed signal or packet on it goes to.
pub(crate) fn route_end<R: Ratchet>(
    vconns: &HashMap<u64, VirtualConnection<R>>,
    peer_cid: u64,
) -> Option<SessionKey> {
    let device = vconns.get(&peer_cid)?.peer_device?;
    Some(SessionKey::new(peer_cid, device))
}

/// Whether a server relays a key exchange from this session to `peer_cid`: only along a live route
/// it forged for the pair, which exists only after the peer accepted this session's request.
pub(crate) fn admits_key_exchange<R: Ratchet>(
    routes: &HashMap<u64, VirtualConnection<R>>,
    peer_cid: u64,
) -> bool {
    routes
        .get(&peer_cid)
        .and_then(VirtualConnection::relay_route)
        .is_some()
}

#[cfg(test)]
mod tests;
