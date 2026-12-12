//! The link core's path outcome (§6.1) as the protocol's `PathAttemptOutcome`: what a managed
//! pair publishes on its path cell and sends the kernel as `NodeResult::PeerPathOutcome`, as the
//! campaign does for a legacy pair. Pure: one value in, one value out.

use citadel_link::{LinkKind, PathAttemptOutcome as LinkOutcome, RouteKind};
use citadel_wire::nat_class::NatClass;

use crate::proto::peer::p2p_outcome::{
    PathAttemptOutcome, PathPlanKind, PathStage, StageFailure, StageOutcome,
};
use crate::proto::peer::p2p_path::P2pPath;

/// `outcome` as the protocol names it; `None` for a C2S link's outcome, which has no P2P form.
/// The server relay is the pair's standing fallback, not an upgrade stage, so its stage is not
/// listed (the campaign never ran one); `peer_nat` stands in when the attempt opened no path.
pub(crate) fn peer_outcome(
    outcome: &LinkOutcome,
    peer_nat: NatClass,
) -> Option<PathAttemptOutcome> {
    if !matches!(outcome.link, LinkKind::Peer { .. }) {
        return None;
    }
    let (path, relayed_both) = match outcome.path {
        Some(RouteKind::Direct | RouteKind::WebRtc { .. }) => (P2pPath::Direct, false),
        Some(RouteKind::Turn { relayed_both }) => (P2pPath::Turn, relayed_both),
        Some(RouteKind::ServerRelay | RouteKind::Server(_)) | None => (P2pPath::ServerRelay, false),
    };
    Some(PathAttemptOutcome {
        peer_cid: outcome.peer_cid,
        attempt: outcome.attempt,
        plan: plan(outcome.plan),
        path,
        relayed_both,
        stages: outcome.stages.iter().filter_map(stage).collect(),
        local_nat: outcome.local_nat,
        peer_nat: outcome.peer_nat.unwrap_or(peer_nat),
        // A managed pair is two native nodes that speak the managed protocol.
        peer_outdated: false,
    })
}

fn plan(kind: citadel_link::PathPlanKind) -> PathPlanKind {
    use citadel_link::PathPlanKind as L;
    match kind {
        L::DirectOnly => PathPlanKind::DirectOnly,
        L::DirectThenTurn => PathPlanKind::DirectThenTurn,
        L::TurnOnly => PathPlanKind::TurnOnly,
        L::TurnThenDirect => PathPlanKind::TurnThenDirect,
        // A pair whose plan tries nothing but the relay (a C2S dial never reaches here).
        _ => PathPlanKind::ServerOnly,
    }
}

fn stage(outcome: &citadel_link::StageOutcome) -> Option<StageOutcome> {
    use citadel_link::PathStage as L;
    let stage = match outcome.stage {
        L::Coordination => PathStage::Coordination,
        L::Direct => PathStage::Direct,
        L::Turn => PathStage::Turn,
        // The relay and a C2S dial are not P2P upgrade stages.
        _ => return None,
    };
    Some(StageOutcome {
        stage,
        result: outcome.result.map_err(failure),
        elapsed: outcome.elapsed,
    })
}

fn failure(failure: citadel_link::StageFailure) -> StageFailure {
    use citadel_link::StageFailure as L;
    match failure {
        L::NatIncompatible => StageFailure::NatIncompatible,
        L::SkippedByPolicy => StageFailure::SkippedByPolicy,
        L::NotConfigured => StageFailure::NotConfigured,
        L::PunchFailed => StageFailure::PunchFailed,
        L::AllocationFailed => StageFailure::AllocationFailed,
        L::PeerUnavailable => StageFailure::PeerUnavailable,
        L::PermissionFailed => StageFailure::PermissionFailed,
        L::ProbeFailed => StageFailure::ProbeFailed,
        L::Signalling => StageFailure::Signalling,
        L::HandshakeFailed => StageFailure::HandshakeFailed,
        L::AttachFailed => StageFailure::AttachFailed,
        L::LocalSocket => StageFailure::LocalSocket,
        L::Timeout => StageFailure::Timeout,
        L::SessionGone => StageFailure::SessionGone,
        L::Unsupported => StageFailure::Unsupported,
        // The server or the peer could not be met: coordinating over the relay failed.
        _ => StageFailure::Signalling,
    }
}

#[cfg(test)]
#[path = "outcome_tests.rs"]
mod tests;
