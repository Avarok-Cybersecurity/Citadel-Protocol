//! What a client's heal of its C2S link tells its application, one event per step: each attempt
//! that failed (why, and when the next one is due), then how the heal ended. Delivered to the
//! kernel as [`NodeResult::LinkHeal`](crate::proto::node_result::NodeResult::LinkHeal).
//! Reporting only: nothing here changes when an attempt runs or what it sends.

use super::ReattachRefusal;
use citadel_link::Millis;
use std::time::Duration;

/// One step of a client healing its session's C2S link. Unsolicited; a kernel that does not show
/// it can ignore it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkHealEvent {
    pub session_cid: u64,
    /// 1-based: the attempt this step is about. A give-up names the last attempt made, `0` when
    /// none could start.
    pub attempt: u32,
    pub step: HealStep,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum HealStep {
    /// The attempt did not reattach. `next_retry_in` is how long from now until the next attempt
    /// starts; `None` when there is no next attempt, and a [`HealStep::GaveUp`] follows.
    Failed {
        reason: HealFailure,
        /// The error as this node saw it, for logs; not for display.
        detail: String,
        next_retry_in: Option<Duration>,
    },
    /// The session carries on over a new path.
    Reattached,
    /// The session cannot be reattached: it ends, and its application signs in afresh. Refused
    /// by the server, or by this client when its own journal no longer holds what the server
    /// lacks ([`ReattachRefusal::JournalOverflow`]) or a rekey round was abandoned while the link
    /// was down ([`ReattachRefusal::RekeyAbandoned`]).
    Refused { reason: ReattachRefusal },
    /// No attempt is left: past the policy's attempt cap, or its grace.
    GaveUp,
}

/// Why one heal attempt did not reattach.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HealFailure {
    /// No new path to the server could be opened.
    Unreachable,
    /// A path opened, but ended before the server answered the reattach.
    Interrupted,
    /// The attempt outlasted the link policy's seal deadline.
    TimedOut,
    /// This node could not seal the reattach (its session keys were unavailable).
    Local,
}

/// How long from `now` until `at`; zero for a time already reached.
pub(crate) fn wait_until(now: Millis, at: Millis) -> Duration {
    Duration::from_millis(at.0.saturating_sub(now.0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_wait_is_measured_from_now_and_never_negative() {
        assert_eq!(
            wait_until(Millis(1_000), Millis(9_000)),
            Duration::from_secs(8)
        );
        assert_eq!(wait_until(Millis(9_000), Millis(1_000)), Duration::ZERO);
    }
}
