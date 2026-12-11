//! What a browser's ICE agent is told to do for one P2P attempt, from the attempt's
//! [`P2pPlan`]. A browser runs the hole punch and the TURN relay as one exchange, so the plan's
//! steps become one set of relays and one rule: may it connect directly at all.
//! Pure: no I/O, no clock.

use std::time::SystemTime;

use citadel_wire::udp_traversal::turn_relay::TurnServerCredential;

use super::p2p_outcome::PathStage;
use super::p2p_plan::{P2pPlan, PlanStep};

/// The ICE exchange of one attempt.
#[derive(Clone, Debug)]
pub(crate) struct IcePlan {
    /// Relays with unexpired credentials, in configured order. A browser tries them all at once.
    pub(crate) relays: Vec<TurnServerCredential>,
    /// Only relayed candidates may be gathered: the peer must never learn this one's addresses.
    pub(crate) relay_only: bool,
}

/// `None` when the plan forbids the direct path and no relay is usable: nothing is tried and the
/// connection stays on the server relay, rather than being made directly.
pub(crate) fn ice_plan(plan: &P2pPlan, now: SystemTime) -> Option<IcePlan> {
    let relays: Vec<_> = plan
        .steps
        .iter()
        .filter_map(|timed| match &timed.step {
            PlanStep::Turn(config) => Some(config),
            PlanStep::Direct => None,
        })
        .flat_map(|config| config.usable_servers(now).cloned())
        .collect();
    let relay_only = !plan.tries(PathStage::Direct);
    (!relay_only || !relays.is_empty()).then_some(IcePlan { relays, relay_only })
}

#[cfg(test)]
#[path = "p2p_ice_plan_tests.rs"]
mod tests;
