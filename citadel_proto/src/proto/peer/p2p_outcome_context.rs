//! Assembling a [`PathAttemptOutcome`] from what a connection's plan does not try and what an
//! attempt ran. Pure: no I/O, no clock.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use citadel_wire::nat_class::NatClass;

use super::p2p_outcome::{
    AttemptReport, PathAttemptOutcome, PathPlanKind, PathStage, StageFailure, StageOutcome,
};
use super::p2p_path::{P2pPath, P2pRoute};
use super::p2p_plan::P2pPlan;

/// What a connection's attempts have in common.
pub(crate) struct OutcomeContext {
    pub(crate) peer_cid: u64,
    pub(crate) plan: PathPlanKind,
    /// The stages the plan does not try, with the reason.
    pub(crate) not_tried: Vec<StageOutcome>,
    pub(crate) local_nat: NatClass,
    pub(crate) peer_nat: NatClass,
    /// The peer's version meets only its own kind of node directly.
    pub(crate) peer_predates_transports: bool,
    /// An attempt found the peer outdated: one it does not join at all says no more than that.
    outdated: AtomicBool,
}

impl OutcomeContext {
    pub(crate) fn new(
        peer_cid: u64,
        plan: &P2pPlan,
        direct_impossible: bool,
        local_nat: NatClass,
        peer_nat: NatClass,
        peer_predates_transports: bool,
    ) -> Self {
        let (kind, not_tried) = plan_stages(plan, direct_impossible);
        Self {
            peer_cid,
            plan: kind,
            not_tried,
            local_nat,
            peer_nat,
            peer_predates_transports,
            outdated: AtomicBool::new(false),
        }
    }

    /// The outcome of attempt `attempt`, whose coordination took `coordination` and whose
    /// platform attempt reported `report`.
    pub(crate) fn outcome(
        &self,
        attempt: u32,
        coordination: Duration,
        report: AttemptReport,
    ) -> PathAttemptOutcome {
        let mut stages = vec![tried(PathStage::Coordination, Ok(()), coordination)];
        stages.extend(self.not_tried.iter().copied());
        stages.extend(report.stages);
        stages.sort_by_key(|s| s.stage);
        let (path, relayed_both) = match report.route {
            Some(P2pRoute::Direct) => (P2pPath::Direct, false),
            Some(P2pRoute::Turn { relayed_both }) => (P2pPath::Turn, relayed_both),
            None => (P2pPath::ServerRelay, false),
        };
        let peer_outdated = self.peer_predates_transports && took_no_part(&stages);
        self.outdated.store(peer_outdated, Ordering::Relaxed);
        self.reported(attempt, stages, path, relayed_both, peer_outdated)
    }

    fn reported(
        &self,
        attempt: u32,
        stages: Vec<StageOutcome>,
        path: P2pPath,
        relayed_both: bool,
        peer_outdated: bool,
    ) -> PathAttemptOutcome {
        PathAttemptOutcome {
            peer_outdated,
            peer_cid: self.peer_cid,
            attempt,
            plan: self.plan,
            path,
            relayed_both,
            stages,
            local_nat: self.local_nat,
            peer_nat: self.peer_nat,
        }
    }

    /// The outcome of an attempt that never reached a punch: the peers did not meet.
    pub(crate) fn unmet(
        &self,
        attempt: u32,
        failure: StageFailure,
        elapsed: Duration,
    ) -> PathAttemptOutcome {
        let stages = vec![tried(PathStage::Coordination, Err(failure), elapsed)];
        let outdated = self.outdated.load(Ordering::Relaxed);
        self.reported(attempt, stages, P2pPath::ServerRelay, false, outdated)
    }
}

/// Whether nothing was heard of the peer in the stages tried. Once a first stage went unanswered
/// the next one only runs out of time.
fn took_no_part(stages: &[StageOutcome]) -> bool {
    let unanswered = [StageFailure::PeerUnmet, StageFailure::Timeout];
    let mut tried = stages
        .iter()
        .filter(|s| s.stage != PathStage::Coordination && !s.elapsed.is_zero())
        .peekable();
    tried
        .peek()
        .is_some_and(|first| first.result == Err(StageFailure::PeerUnmet))
        && tried.all(|s| s.result.is_err_and(|why| unanswered.contains(&why)))
}

pub(crate) fn tried(
    stage: PathStage,
    result: Result<(), StageFailure>,
    elapsed: Duration,
) -> StageOutcome {
    StageOutcome {
        stage,
        result,
        elapsed,
    }
}

/// The plan's kind, and the stages it does not try with the reason for each.
fn plan_stages(plan: &P2pPlan, direct_impossible: bool) -> (PathPlanKind, Vec<StageOutcome>) {
    let skipped = |stage, why| tried(stage, Err(why), Duration::ZERO);
    let mut not_tried = Vec::new();
    if !plan.tries(PathStage::Direct) {
        let why = if direct_impossible {
            StageFailure::NatIncompatible
        } else {
            StageFailure::SkippedByPolicy
        };
        not_tried.push(skipped(PathStage::Direct, why));
    }
    if !plan.tries(PathStage::Turn) {
        let why = if plan.turn_configured {
            StageFailure::SkippedByPolicy
        } else {
            StageFailure::NotConfigured
        };
        not_tried.push(skipped(PathStage::Turn, why));
    }
    (plan.kind(), not_tried)
}
