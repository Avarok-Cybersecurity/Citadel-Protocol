use std::time::Duration;

use citadel_link::{
    ConnectionId, Incarnation, LinkKind, PathAttemptOutcome as LinkOutcome, PathTrigger,
    PunchReuse, RouteId, RouteKind,
};
use citadel_types::proto::{IpTranslationClass, NatClass, PortTranslationClass};

use super::peer_outcome;
use crate::proto::peer::p2p_outcome::{PathPlanKind, PathStage, StageFailure};
use crate::proto::peer::p2p_path::P2pPath;

fn nat(port_translation: PortTranslationClass) -> NatClass {
    NatClass {
        ip_translation: IpTranslationClass::Constant,
        port_translation,
        ipv6_enabled: false,
    }
}

fn link_stage(
    stage: citadel_link::PathStage,
    result: Result<(), citadel_link::StageFailure>,
) -> citadel_link::StageOutcome {
    citadel_link::StageOutcome {
        stage,
        result,
        elapsed: Duration::from_millis(7),
    }
}

/// A relay-only pair whose TURN allocation failed: it attached the server relay.
fn relayed(link: LinkKind) -> LinkOutcome {
    use citadel_link::{PathStage as S, StageFailure as F};
    LinkOutcome {
        peer_cid: 9,
        attempt: 1,
        plan: citadel_link::PathPlanKind::TurnOnly,
        path: Some(RouteKind::ServerRelay),
        stages: vec![
            link_stage(S::Coordination, Ok(())),
            link_stage(S::Direct, Err(F::SkippedByPolicy)),
            link_stage(S::Turn, Err(F::AllocationFailed)),
            link_stage(S::Relay, Ok(())),
        ],
        local_nat: nat(PortTranslationClass::Identity),
        peer_nat: None,
        link,
        trigger: PathTrigger::Initial,
        punch: PunchReuse::Fresh,
        incarnation: Some(Incarnation::first(ConnectionId(3))),
        route_id: Some(RouteId(1)),
        downtime: None,
        stage_started_at: vec![Duration::ZERO; 4],
    }
}

const PEER: LinkKind = LinkKind::Peer {
    local_cid: 4,
    peer_cid: 9,
};

#[test]
fn a_relayed_attempt_reads_as_the_campaigns_server_relay_outcome() {
    let peer_nat = nat(PortTranslationClass::Unpredictable);
    let outcome = peer_outcome(&relayed(PEER), peer_nat).expect("a P2P outcome");
    assert_eq!(outcome.peer_cid, 9);
    assert_eq!(outcome.attempt, 1);
    assert_eq!(outcome.plan, PathPlanKind::TurnOnly);
    assert_eq!(outcome.path, P2pPath::ServerRelay);
    assert_eq!(outcome.time_to_connect(), None);
    let stages: Vec<_> = outcome.stages.iter().map(|s| (s.stage, s.result)).collect();
    assert_eq!(
        stages,
        vec![
            (PathStage::Coordination, Ok(())),
            (PathStage::Direct, Err(StageFailure::SkippedByPolicy)),
            (PathStage::Turn, Err(StageFailure::AllocationFailed)),
        ],
        "the relay is the fallback, not a stage the campaign reports"
    );
    assert_eq!(outcome.peer_nat, peer_nat, "no path opened: the pair's NAT");
}

#[test]
fn a_turn_win_keeps_its_relay_mode_and_the_peers_nat() {
    let mut turn = relayed(PEER);
    turn.path = Some(RouteKind::Turn { relayed_both: true });
    turn.peer_nat = Some(nat(PortTranslationClass::Identity));
    let outcome = peer_outcome(&turn, nat(PortTranslationClass::Unpredictable)).unwrap();
    assert_eq!(outcome.path, P2pPath::Turn);
    assert!(outcome.relayed_both);
    assert_eq!(outcome.peer_nat, nat(PortTranslationClass::Identity));
    assert!(outcome.time_to_connect().is_some());
}

#[test]
fn a_server_links_outcome_has_no_p2p_form() {
    assert!(peer_outcome(
        &relayed(LinkKind::Server),
        nat(PortTranslationClass::Identity)
    )
    .is_none());
}
