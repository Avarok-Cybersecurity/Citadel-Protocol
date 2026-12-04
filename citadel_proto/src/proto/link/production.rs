//! The link policy every production node is built with: the agent, the native workspace server
//! and the hosted tenant server. One definition in the SDK, beside
//! [`KeepAlivePolicy::DEFAULT_SERVER`](crate::proto::keep_alive_policy::KeepAlivePolicy::DEFAULT_SERVER),
//! so both ends of every link run the same bounds (`citadel_link::policy`: the Leader heals
//! first, the Loser waits a fixed `loser_redial_wait` more, and neither draws anything at
//! random).
//!
//! The values are the P2P campaign's own (2 s first retry doubling to 60 s, a 5 s re-arm floor
//! doubling to 300 s), so a managed node is timed like the legacy one it replaces, and the
//! reattach grace is the owner's 5 minutes (Q2).

use std::sync::Arc;
use std::time::Duration;

use citadel_link::{Backoff, FlapPolicy, HealPolicy, JournalPolicy, LinkPolicy};

use super::{LinkManagerMode, ManagedLinks, ManagedLinksError, RuntimeClock};

const fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// Every bound of a production link.
pub const PRODUCTION_LINK_POLICY: LinkPolicy = LinkPolicy {
    heal: HealPolicy {
        backoff: Backoff {
            first_wait: secs(2),
            factor: 2,
            max_wait: secs(60),
        },
        max_attempts: Some(6),
        give_up_after: None,
    },
    reattach_grace: secs(300),
    flap: FlapPolicy {
        window: secs(60),
        max_transitions: 5,
        hold: secs(20),
    },
    direct_rendezvous_budget: secs(5),
    rendezvous_deadline: secs(30),
    seal_deadline: secs(30),
    probe_interval: None,
    settings_deadline: secs(30),
    loser_redial_wait: secs(2),
    rearm: Backoff {
        first_wait: secs(5),
        factor: 2,
        max_wait: secs(300),
    },
    // Acknowledged every 64 frames, the journal holds what is in flight: far below its bounds
    // unless the other end stops reading. 8192 frames or 32 MiB, whichever comes first, is a few
    // seconds of a fast transfer; past it a dropped session signs in afresh, as a legacy one does.
    journal: JournalPolicy {
        max_frames: 8192,
        max_bytes: 32 * 1024 * 1024,
        ack_every: 64,
    },
};

impl LinkManagerMode {
    /// The mode of a production node: managed, on the runtime's clock, under
    /// [`PRODUCTION_LINK_POLICY`].
    pub fn production() -> Result<Self, ManagedLinksError> {
        let links = ManagedLinks::new(Arc::new(RuntimeClock::new()), PRODUCTION_LINK_POLICY)?;
        Ok(LinkManagerMode::Managed(links))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_nodes_are_managed_under_a_policy_the_sdk_accepts() {
        assert_eq!(PRODUCTION_LINK_POLICY.validate(), Ok(()));
        let mode = LinkManagerMode::production().expect("the production policy is refused");
        let links = mode.managed().expect("production nodes are managed");
        assert_eq!(links.policy(), &PRODUCTION_LINK_POLICY);
        assert_eq!(links.reattach_grace(), secs(300));
    }
}
