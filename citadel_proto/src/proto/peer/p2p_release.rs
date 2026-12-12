//! Giving up a TURN route that nothing uses (`PathControl::release`, and the idle rule).
//!
//! A TURN route holds an allocation on a relay the operator pays for, and a connection keeps its
//! route for as long as it lives: a session nobody signs out of would hold one for ever. So a TURN
//! route is released, back to the server relay, when the application asks or when it has been
//! idle for [`TURN_IDLE_RELEASE`]: no message or file crossed it and nothing [held](PathHold) it.
//! Probes, keep-alives and the relay's own refreshes are not use. A direct route costs no relay
//! and is never released for being idle.
//!
//! A released route parks the campaign on both peers without spending its retry budget (a managed
//! link: both cores stay on the relay, `link::p2p::release`), so nothing takes a new allocation
//! until either application calls `PathControl::upgrade`.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use citadel_io::time::Instant;
use citadel_io::tokio::sync::Notify;

use super::p2p_path::{P2pPath, P2pPathCell};

/// How long a TURN route may carry nothing before it is released.
pub const TURN_IDLE_RELEASE: Duration = Duration::from_secs(5 * 60);
/// How often an idle TURN route is looked at; a release can come this much later than due.
pub(crate) const IDLE_CHECK: Duration = Duration::from_secs(15);

/// A release asked for, and the holds keeping a route in use. Shared by the connection's path
/// cell, so it outlives `PeerChannel::split` as the cell does.
#[derive(Debug, Default)]
pub(crate) struct ReleaseSlot {
    asked: AtomicBool,
    holds: AtomicUsize,
    changed: Notify,
}

impl ReleaseSlot {
    pub(crate) fn request(&self) {
        self.asked.store(true, Ordering::Release);
        self.changed.notify_one();
    }

    /// Takes the request, if one is pending.
    pub(crate) fn take(&self) -> bool {
        self.asked.swap(false, Ordering::AcqRel)
    }

    fn is_asked(&self) -> bool {
        self.asked.load(Ordering::Acquire)
    }

    pub(crate) fn is_held(&self) -> bool {
        self.holds.load(Ordering::Acquire) > 0
    }

    /// Resolves at the next request or change of holds.
    pub(crate) async fn changed(&self) {
        self.changed.notified().await
    }
}

/// Keeps a connection's TURN route in use while it lives, as a call does whose media the idle
/// rule cannot see. From `PathControl::hold`.
#[derive(Debug)]
pub struct PathHold(Arc<ReleaseSlot>);

impl PathHold {
    pub(crate) fn new(slot: Arc<ReleaseSlot>) -> Self {
        slot.holds.fetch_add(1, Ordering::AcqRel);
        Self(slot)
    }
}

impl Drop for PathHold {
    fn drop(&mut self) {
        self.0.holds.fetch_sub(1, Ordering::AcqRel);
        self.0.changed.notify_one();
    }
}

/// Counts a route's quiet time from samples of its use counter.
#[derive(Debug)]
pub(crate) struct IdleClock {
    uses: u64,
    quiet: Duration,
}

impl IdleClock {
    pub(crate) fn new(uses: u64) -> Self {
        Self {
            uses,
            quiet: Duration::ZERO,
        }
    }

    /// Records `elapsed` since the last sample, which read `uses`. Whether the route is now due
    /// to be released: no message or file for [`TURN_IDLE_RELEASE`], and not held. A hold does
    /// not restart the quiet time, so a call that carried no message releases as it ends.
    pub(crate) fn sample(&mut self, uses: u64, elapsed: Duration, held: bool) -> bool {
        if uses != self.uses {
            self.uses = uses;
            self.quiet = Duration::ZERO;
        } else {
            self.quiet += elapsed;
        }
        self.quiet >= TURN_IDLE_RELEASE && !held
    }
}

/// Resolves once the connection's route is on TURN and either the application asked for a
/// release or the route is due as idle. Quiet time counts only while the route is on TURN.
pub(crate) async fn release_due(cell: &P2pPathCell) {
    let slot = cell.release_slot();
    let uses = || cell.byte_counters().uses();
    let mut paths = cell.subscribe();
    let mut clock = IdleClock::new(uses());
    let mut sampled = Instant::now();
    loop {
        let on_turn = paths.borrow_and_update().path == P2pPath::Turn;
        let now = Instant::now();
        let elapsed = now.duration_since(sampled);
        sampled = now;
        if !on_turn {
            clock = IdleClock::new(uses());
        } else if clock.sample(uses(), elapsed, slot.is_held()) || slot.is_asked() {
            log::info!(target: "citadel", "Releasing a TURN route (asked: {}); the connection moves to the server relay", slot.is_asked());
            return;
        }
        citadel_io::tokio::select! {
            _ = citadel_io::time::sleep(IDLE_CHECK) => {}
            _ = slot.changed() => {}
            changed = paths.changed() => if changed.is_err() {
                // The connection is gone, and its route with it.
                std::future::pending::<()>().await
            },
        }
    }
}

/// While the connection is attached (a legacy campaign): cuts its route once a release is due
/// ([`release_due`]), leaving the request set for the campaign, which then parks instead of
/// retrying. Never returns; the campaign drops it once the route is gone.
pub(crate) async fn release_when_due(
    cell: &P2pPathCell,
    cut: &impl Fn(),
) -> std::convert::Infallible {
    release_due(cell).await;
    cell.release_slot().request();
    cut();
    std::future::pending().await
}

#[cfg(test)]
#[path = "p2p_release_tests.rs"]
mod tests;
