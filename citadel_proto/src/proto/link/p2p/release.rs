//! A managed pair giving up its TURN route (`p2p_release`): asked for, or idle.
//!
//! Both ends wait in one `net_select` on [`RELEASED`] for a release to come due on either, then
//! both mark it and meet once more before either cuts, so each end's watch reports the fall-back
//! as `LossCause::Released`, and each core stays on the server relay instead of healing, until
//! `PathControl::upgrade` from either end. Without the marks the end that did not release would
//! heal into a new allocation.
//!
//! A peer older than this never joins the `net_select`, so a release due here goes ahead alone
//! after [`PEER_RELEASE_WAIT`]. That peer then heals; its heal meets this end before it allocates
//! anything (`P2pEstablisher::meet`), and this end, parked, never comes, so it allocates nothing.

use std::sync::Arc;
use std::time::Duration;

use citadel_crypt::ratchets::Ratchet;

use citadel_io::tokio::sync::Notify;
use netbeam::sync::network_endpoint::NetworkEndpoint;

use super::context::P2pLinkContext;
use crate::proto::misc::platform_ops::PlatformOps;
use crate::proto::peer::coordination::RELEASED;
use crate::proto::peer::p2p_path::{P2pPath, P2pPathCell};
use crate::proto::peer::p2p_release::release_due;
use crate::proto::session::CitadelSession;

/// How long a release due here waits for the peer to take part before going ahead alone.
pub(crate) const PEER_RELEASE_WAIT: Duration = Duration::from_secs(10);

/// Carries every release of the pair's TURN route, from either end, until the connection ends.
/// `cut` moves the connection onto the server relay. Never returns: a failed endpoint ends the
/// connection, and this with it.
pub(crate) async fn carry_releases(
    app: NetworkEndpoint,
    cell: P2pPathCell,
    cut: impl Fn(),
) -> std::convert::Infallible {
    let released = app.on(RELEASED);
    loop {
        // The release is watched for outside the `net_select`, which polls its future only once
        // the peer has joined: a peer that never joins would otherwise keep it from coming due.
        let due_here = Notify::new();
        let alone = async {
            release_due(&cell).await;
            due_here.notify_one();
            citadel_io::time::sleep(PEER_RELEASE_WAIT).await;
        };
        let shared = citadel_io::tokio::select! {
            agreed = released.net_select(due_here.notified()) => match agreed {
                Ok(_) => true,
                Err(err) => {
                    log::warn!(target: "citadel", "TURN releases can no longer be shared with the peer: {err}");
                    match std::future::pending::<std::convert::Infallible>().await {}
                }
            },
            _ = alone => {
                log::warn!(target: "citadel", "The peer took no part in releasing the TURN route (it predates releases); releasing it alone");
                false
            }
        };
        // Only a route on TURN is released; a request left for any other would release the next.
        let release = cell.status().path == P2pPath::Turn;
        if release {
            cell.release_slot().request();
        }
        if shared && released.sync().await.is_err() {
            log::warn!(target: "citadel", "The coordination endpoint failed while releasing the TURN route");
            match std::future::pending::<std::convert::Infallible>().await {}
        }
        if release {
            cut();
            cell.stop_upgrading();
        }
    }
}

/// Moves the pair's connection off its P2P route onto the server relay, as a lost route does.
pub(super) fn cut_route<R: Ratchet, T: PlatformOps>(ctx: Arc<P2pLinkContext<R, T>>) -> impl Fn() {
    move || {
        if let Some(session) = CitadelSession::upgrade_weak(&ctx.session) {
            let mut state_container = inner_mut_state!(session.state_container);
            let _ = state_container.cut_direct_route(ctx.peer_cid);
        }
    }
}

#[cfg(test)]
#[path = "release_tests.rs"]
mod tests;
