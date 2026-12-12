//! Re-arming a P2P path campaign that gave up (`PeerChannel::upgrade`).
//!
//! A campaign whose retry budget is spent, or whose first attempt failed, used to end, leaving the
//! connection on the server relay for life. It parks instead:
//! both peers wait in one `net_select` on the coordination endpoint, each side's future being "my
//! application asked for an upgrade". Whichever side asks first wakes both, the budget and backoff
//! start afresh, and the campaign retries as it does after a fall-back. Either side may ask, and
//! the other need not.
//!
//! Before every retry the two peers exchange whether they want the UDP channel back
//! ([`rendezvous`]). A retry restores it when either asked and this connection began with one;
//! otherwise retries keep the reliable path only. A restored UDP channel reaches the application
//! on `PeerChannel::take_restored_udp`, on both peers.

use crate::proto::peer::coordination::{PARKED, RETRY_RENDEZVOUS};
use crate::proto::peer::p2p_campaign::RECOVERY_ATTEMPTS;
use crate::proto::peer::p2p_path::{P2pPath, P2pPathCell};
use crate::proto::peer::p2p_release::PathHold;
use citadel_io::tokio::sync::Notify;
use citadel_io::{error, ErrorCode, NetworkError};
use citadel_types::proto::UdpMode;
use netbeam::sync::network_endpoint::NetworkEndpoint;
use serde::{Deserialize, Serialize};

/// What the application asked of the campaign that it has not yet taken up.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
struct Asked {
    /// A retry, with a fresh budget (`PathControl::upgrade`).
    retry: bool,
    /// The UDP channel back with the next retry, whether or not one is asked for.
    restore_udp: bool,
}

/// The upgrade an application asked for and the campaign has not yet taken up.
#[derive(Default)]
pub(crate) struct RearmSlot {
    /// Several requests merge (each flag OR-ed).
    pending: citadel_io::Mutex<Asked>,
    asked: Notify,
}

impl std::fmt::Debug for RearmSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RearmSlot")
            .field("pending", &*self.pending.lock())
            .finish()
    }
}

impl RearmSlot {
    pub(crate) fn request(&self, restore_udp: bool) {
        let mut pending = self.pending.lock();
        pending.retry = true;
        pending.restore_udp |= restore_udp;
        self.asked.notify_one();
    }

    /// The UDP channel back with the next retry, asking for none.
    pub(crate) fn request_udp(&self) {
        self.pending.lock().restore_udp = true;
    }

    /// Resolves once a retry is asked for, leaving it for [`Self::take`].
    pub(crate) async fn requested(&self) {
        loop {
            if self.pending.lock().retry {
                return;
            }
            self.asked.notified().await;
        }
    }

    /// Takes a pending request in full: whether a retry was asked for, and whether UDP was.
    pub(crate) fn take_udp(&self) -> (bool, bool) {
        let taken = std::mem::take(&mut *self.pending.lock());
        (taken.retry, taken.restore_udp)
    }
}

/// Waits, parked, until either peer asks for an upgrade. `false` when the coordination endpoint
/// failed, which ends the campaign.
pub(crate) async fn park(app: &NetworkEndpoint, slot: &RearmSlot) -> bool {
    match app.on(PARKED).net_select(slot.requested()).await {
        Ok(_) => true,
        Err(err) => {
            log::warn!(target: "citadel", "P2P campaign could not stay parked: {err}");
            false
        }
    }
}

/// What each peer brings to a retry's rendezvous.
#[derive(Serialize, Deserialize, Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Terms {
    /// The application asked for an upgrade since the last rendezvous.
    pub requested: bool,
    pub restore_udp: bool,
    /// Retries this side has left, counting the one about to be made.
    pub budget: u32,
}

/// What both peers agree a retry is.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Retry {
    pub udp_mode: UdpMode,
    /// Retries left, counting this one; 0 means none is made and both peers park.
    pub budget: u32,
}

/// The agreement both peers compute alike: a request from either side earns a fresh budget,
/// otherwise the smaller budget holds (so both give up together and park together), and UDP is
/// restored when either asked and the connection began with it.
pub(crate) fn agree(mine: Terms, theirs: Terms, original: UdpMode) -> Retry {
    let requested = mine.requested || theirs.requested;
    let restore = (mine.restore_udp || theirs.restore_udp) && original == UdpMode::Enabled;
    Retry {
        udp_mode: if restore {
            UdpMode::Enabled
        } else {
            UdpMode::Disabled
        },
        budget: if requested {
            RECOVERY_ATTEMPTS
        } else {
            mine.budget.min(theirs.budget)
        },
    }
}

/// Meets the peer before a retry and agrees on it (see [`agree`]).
pub(crate) async fn rendezvous(
    app: &NetworkEndpoint,
    slot: &RearmSlot,
    original: UdpMode,
    budget: u32,
) -> Result<Retry, anyhow::Error> {
    let app = app.on(RETRY_RENDEZVOUS);
    let (requested, restore_udp) = slot.take_udp();
    let mine = Terms {
        requested,
        restore_udp,
        budget,
    };
    let theirs = app.sync_exchange_payload(mine).await?;
    Ok(agree(mine, theirs, original))
}

/// Asks a connection's P2P campaign to try again (see the module docs). It outlives
/// `PeerChannel::split`, as [`P2pPathCell`] does.
#[derive(Clone, Debug)]
pub struct PathControl {
    cell: P2pPathCell,
}

impl PathControl {
    pub(crate) fn new(cell: P2pPathCell) -> Self {
        Self { cell }
    }

    /// Re-arms the campaign: a fresh retry budget, as after a fall-back, whether it gave up or
    /// is still retrying. `restore_udp` asks for the UDP channel back; a connection that began
    /// with one then gets a new one, delivered on `PeerChannel::take_restored_udp`. Progress shows
    /// on the path cell as always (`upgrading`, then the path or `upgrading = false` again).
    /// Nothing to do on a P2P path. Refused when the campaign has ended, or when the connection
    /// closed.
    pub fn upgrade(&self, restore_udp: bool) -> Result<(), NetworkError> {
        let status = self.cell.status();
        if let Some(err) = refuse_upgrade(status.closed, self.cell.campaign_alive()) {
            return Err(err);
        }
        // An upgrade overrides a release not yet carried out.
        let _ = self.cell.release_slot().take();
        if !status.is_p2p() {
            self.cell.rearm().request(restore_udp);
        }
        Ok(())
    }

    /// Asks that the next retry after a fall-back bring the UDP channel back, without asking for
    /// a retry: a campaign that would not retry (it gave up, or the route was
    /// [released](Self::release)) stays where it is. Nothing to do on a P2P path.
    pub fn restore_udp_on_retry(&self) {
        if !self.cell.status().is_p2p() {
            self.cell.rearm().request_udp();
        }
    }

    /// Releases the connection's TURN route, moving it to the server relay, and keeps it there
    /// until either peer calls [`Self::upgrade`] (see `p2p_release`). `true` when there was one;
    /// a direct route or the server relay is left as it is.
    pub fn release(&self) -> bool {
        let status = self.cell.status();
        let on_turn = !status.closed && status.path == P2pPath::Turn;
        if on_turn {
            self.cell.release_slot().request();
        }
        on_turn
    }

    /// Keeps the connection's TURN route from being released as idle while the hold lives, for
    /// traffic the idle rule does not count (it counts messages and files, not UDP datagrams).
    pub fn hold(&self) -> PathHold {
        PathHold::new(self.cell.release_slot().clone())
    }
}

/// Why an upgrade cannot be asked for, checked before the request is recorded.
pub(crate) fn refuse_upgrade(closed: bool, campaign_alive: bool) -> Option<NetworkError> {
    if closed {
        return Some(error!(
            ErrorCode::P2pUpgradeUnavailable,
            "the connection closed"
        ));
    }
    if !campaign_alive {
        return Some(error!(
            ErrorCode::P2pUpgradeUnavailable,
            "the campaign ended (its peer never met it, or the connection was superseded)"
        ));
    }
    None
}

#[cfg(all(test, not(target_family = "wasm")))]
#[path = "p2p_rearm_tests.rs"]
mod tests;
