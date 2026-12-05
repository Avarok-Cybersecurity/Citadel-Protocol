//! Whether a direct P2P route has earned the connection's traffic, and whether it keeps it.
//!
//! An open channel proves nothing: a WebRTC data channel can open and then carry nothing (a page
//! host that drops sends, a middlebox that passes the handshake and blackholes the rest). So a
//! direct route starts as a candidate that carries no traffic, and is promoted only once a probe
//! sealed under the peer session has gone out over it and its answer has come back. After
//! promotion the probes go on; a route whose probes or message acks stop coming back is demoted
//! to the server relay, which re-sends everything not yet acknowledged
//! ([`DirectJournal`](super::direct_journal::DirectJournal)).
//!
//! This module is the decision only (no clock, no I/O): the caller passes elapsed time in and
//! acts on the [`ProbeStep`] it gets back.

use std::collections::VecDeque;
use std::time::Duration;

/// When a direct route is trusted, and when it stops being. There is no `Default`: the node's
/// configuration chooses (see [`DirectPathPolicy::CONSERVATIVE`] for the values the SDK uses
/// where a browser node is built without one).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectPathPolicy {
    /// How often a probe goes out over the direct route, before and after promotion.
    pub probe_interval: Duration,
    /// A candidate with no probe answered within this long is abandoned; a promoted route whose
    /// last answered probe is this old is demoted.
    pub probe_timeout: Duration,
    /// A promoted route whose oldest unacknowledged message is this old is demoted.
    pub ack_timeout: Duration,
}

impl DirectPathPolicy {
    /// Probe every 2 s; give up on (or demote) a route after 10 s without an answered probe, or
    /// with a message unacknowledged for 10 s. Five missed probes before a demotion keeps a
    /// briefly stalled mobile link from flapping, and no message waits more than about 10 s for
    /// its re-send over the relay.
    pub const CONSERVATIVE: Self = Self {
        probe_interval: Duration::from_secs(2),
        probe_timeout: Duration::from_secs(10),
        ack_timeout: Duration::from_secs(10),
    };

    /// A policy, refused when a timeout is zero or a probe could not be answered before its
    /// route timed out (`probe_interval` must be below `probe_timeout`).
    pub fn new(
        probe_interval: Duration,
        probe_timeout: Duration,
        ack_timeout: Duration,
    ) -> Result<Self, String> {
        if probe_interval.is_zero() || probe_timeout.is_zero() || ack_timeout.is_zero() {
            return Err("every direct-path threshold must be above zero".into());
        }
        if probe_interval >= probe_timeout.min(ack_timeout) {
            return Err(format!(
                "the probe interval ({probe_interval:?}) must be below the probe timeout ({probe_timeout:?}) and the ack timeout ({ack_timeout:?})"
            ));
        }
        Ok(Self {
            probe_interval,
            probe_timeout,
            ack_timeout,
        })
    }
}

#[cfg(not(target_family = "wasm"))]
impl DirectPathPolicy {
    /// The policy as a native direct path's QUIC liveness: a keep-alive every probe interval
    /// (each one answered by the peer's ack), and the connection given up, so the route demoted,
    /// once nothing has come back for the shorter of the two timeouts.
    pub fn liveness(&self) -> Result<citadel_wire::quic::PathLiveness, anyhow::Error> {
        citadel_wire::quic::PathLiveness::new(
            self.probe_interval,
            self.probe_timeout.min(self.ack_timeout),
        )
    }
}

/// The direct-path policy every production node is built with: the agent (desktop and in-page),
/// the native workspace server and the hosted tenant server. The conservative values, named for
/// the role so production code states which policy it runs.
pub const PRODUCTION_DIRECT_PATH_POLICY: DirectPathPolicy = DirectPathPolicy::CONSERVATIVE;

/// Why a promoted direct route was demoted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DemoteReason {
    ProbeTimeout,
    AckTimeout,
}

/// What the caller does next. (A 16-byte `Copy` value returned by value: the nonce makes one
/// variant larger than the rest, which costs nothing here.)
#[allow(variant_size_differences)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeStep {
    Wait,
    /// Send a probe carrying this nonce over the direct route.
    Probe(u64),
    /// The candidate's probe came back: make it the connection's route.
    Promote,
    /// The candidate never answered: close it; traffic stays on the relay.
    Abandon,
    /// The promoted route stopped delivering: fall back to the relay.
    Demote(DemoteReason),
}

/// The probes still awaiting an answer: more than a timeout's worth could never all be live.
const OUTSTANDING: usize = 16;

pub struct DirectProbe {
    policy: DirectPathPolicy,
    next_nonce: u64,
    outstanding: VecDeque<u64>,
    last_probe: Option<Duration>,
    /// When the candidate started, then when a probe was last answered.
    last_answer: Duration,
    promoted: bool,
}

impl DirectProbe {
    /// A candidate route, starting at `now`. `nonce_seed` should be random: an answer only counts
    /// for a nonce this route sent.
    pub fn new(policy: DirectPathPolicy, nonce_seed: u64, now: Duration) -> Self {
        Self {
            policy,
            next_nonce: nonce_seed,
            outstanding: VecDeque::with_capacity(OUTSTANDING),
            last_probe: None,
            last_answer: now,
            promoted: false,
        }
    }

    #[cfg(test)]
    pub fn is_promoted(&self) -> bool {
        self.promoted
    }

    /// The next step at `now`. `oldest_unacked`: how long the oldest message sent over this
    /// route has waited for its ack, if any is waiting.
    pub fn on_tick(&mut self, now: Duration, oldest_unacked: Option<Duration>) -> ProbeStep {
        let silent = now.saturating_sub(self.last_answer);
        if self.promoted {
            if oldest_unacked.is_some_and(|age| age >= self.policy.ack_timeout) {
                return ProbeStep::Demote(DemoteReason::AckTimeout);
            }
            if silent >= self.policy.probe_timeout {
                return ProbeStep::Demote(DemoteReason::ProbeTimeout);
            }
        } else if silent >= self.policy.probe_timeout {
            return ProbeStep::Abandon;
        }
        let due = self
            .last_probe
            .is_none_or(|sent| now.saturating_sub(sent) >= self.policy.probe_interval);
        if !due {
            return ProbeStep::Wait;
        }
        let nonce = self.next_nonce;
        self.next_nonce = self.next_nonce.wrapping_add(1);
        if self.outstanding.len() == OUTSTANDING {
            let _ = self.outstanding.pop_front();
        }
        self.outstanding.push_back(nonce);
        self.last_probe = Some(now);
        ProbeStep::Probe(nonce)
    }

    /// An answer to the probe `nonce` arrived at `now`. An answer to a probe this route did not
    /// send changes nothing.
    pub fn on_answer(&mut self, nonce: u64, now: Duration) -> ProbeStep {
        let Some(at) = self.outstanding.iter().position(|sent| *sent == nonce) else {
            return ProbeStep::Wait;
        };
        // Every probe up to this one is settled: an answer proves the route at least this fresh.
        let _ = self.outstanding.drain(..=at);
        self.last_answer = now;
        if self.promoted {
            return ProbeStep::Wait;
        }
        self.promoted = true;
        ProbeStep::Promote
    }
}

#[cfg(test)]
#[path = "direct_probe_tests.rs"]
mod tests;
