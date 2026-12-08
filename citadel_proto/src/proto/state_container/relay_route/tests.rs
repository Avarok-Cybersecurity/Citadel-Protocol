use super::*;
use crate::proto::misc::dual_rwlock::DualRwLock;
use citadel_crypt::ratchets::stacked::StackedRatchet;
use citadel_types::proto::VirtualConnectionType;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

const PEER: u64 = 20;

fn route(forged: bool, live: bool) -> VirtualConnection<StackedRatchet> {
    let (tx, _rx) = crate::proto::outbound_sender::unbounded();
    VirtualConnection {
        connection_type: VirtualConnectionType::LocalGroupPeer {
            session_cid: 10,
            peer_cid: PEER,
        },
        last_delivered_message_timestamp: DualRwLock::from(None),
        is_active: Arc::new(AtomicBool::new(live)),
        sender: forged.then(|| (None, OutboundPrimaryStreamSender::from(tx))),
        endpoint_container: None,
        adjacent_nat_type: None,
        p2p_connection_id: Ticket(0),
        peer_session_init_time: None,
        peer_device: None,
        forged: forged.then(|| ForgedRoute::forged::<StackedRatchet>(ACCEPT, None)),
    }
}

fn routes(forged: bool, live: bool) -> HashMap<u64, VirtualConnection<StackedRatchet>> {
    HashMap::from([(PEER, route(forged, live))])
}

#[test]
fn a_live_forged_route_carries_the_pairs_traffic() {
    assert!(route(true, true).relay_route().is_some());
    assert!(admits_key_exchange(&routes(true, true), PEER));
}

#[test]
fn an_ended_connection_relays_nothing() {
    assert!(route(true, false).relay_route().is_none());
    assert!(!admits_key_exchange(&routes(true, false), PEER));
}

#[test]
fn a_route_the_server_did_not_forge_relays_nothing() {
    assert!(route(false, true).relay_route().is_none());
    assert!(!admits_key_exchange(&routes(false, true), PEER));
}

const ACCEPT: Ticket = Ticket(1);
/// A refusal of the exchange itself (an accept answering no dial of the refusing end's).
const REFUSED: &str = "No dial to peer 10 is in progress";

#[test]
fn a_refusal_of_the_forging_accept_s_exchange_ends_the_route() {
    let routes = routes(true, true);
    assert!(
        !end_refused_route(&routes, PEER, Ticket(2), REFUSED),
        "another exchange's refusal"
    );
    assert!(admits_key_exchange(&routes, PEER));
    assert!(end_refused_route(&routes, PEER, ACCEPT, REFUSED));
    assert!(!admits_key_exchange(&routes, PEER));
}

#[test]
fn a_route_an_exchange_completed_on_outlives_a_refusal() {
    let routes = routes(true, true);
    routes[&PEER].forged.as_ref().unwrap().complete();
    assert!(!end_refused_route(&routes, PEER, ACCEPT, REFUSED));
    assert!(admits_key_exchange(&routes, PEER));
}

#[test]
fn an_accept_over_a_live_route_keeps_its_record_and_over_an_ended_one_starts_anew() {
    let live = route(true, true);
    let kept = ForgedRoute::forged(Ticket(5), Some(&live));
    assert!(kept.refused_by(ACCEPT) && !kept.refused_by(Ticket(5)));
    live.forged.as_ref().unwrap().complete();
    assert!(!kept.refused_by(ACCEPT), "the record is shared, not copied");
    let ended = route(true, false);
    let fresh = ForgedRoute::forged(Ticket(5), Some(&ended));
    assert!(fresh.refused_by(Ticket(5)) && !fresh.refused_by(ACCEPT));
}

#[test]
fn a_key_exchange_with_a_peer_that_never_accepted_is_not_relayed() {
    assert!(!admits_key_exchange(&routes(true, true), PEER + 1));
}

#[test]
fn a_refusal_from_an_end_already_connected_keeps_the_routes() {
    let routes = routes(true, true);
    let connected = already_connected(10);
    assert!(!end_refused_route(&routes, PEER, ACCEPT, &connected));
    assert!(
        admits_key_exchange(&routes, PEER),
        "its link rides the routes"
    );
    assert!(end_refused_route(&routes, PEER, ACCEPT, REFUSED));
}

#[test]
fn a_forge_over_an_existing_route_keeps_its_is_active() {
    for live in [true, false] {
        let mut routes = routes(true, live);
        let held = routes[&PEER].is_active.clone();
        let mut next = route(true, true);
        next.forged = Some(ForgedRoute::forged::<StackedRatchet>(Ticket(9), None));
        assert!(forge_route(&mut routes, PEER, next), "a route existed");
        assert!(Arc::ptr_eq(&held, &routes[&PEER].is_active));
        assert!(held.load(Ordering::SeqCst), "the accept's route is live");
        assert_eq!(routes[&PEER].forged.as_ref().unwrap().by(), Ticket(9));
    }
    let mut empty = HashMap::new();
    assert!(!forge_route(&mut empty, PEER, route(true, true)));
    assert!(admits_key_exchange(&empty, PEER));
}
