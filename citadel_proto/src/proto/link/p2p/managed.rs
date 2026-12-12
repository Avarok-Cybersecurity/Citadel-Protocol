//! The P2P link under `LinkManagerMode::Managed`: the pair's `RobustConnectionManager`, its
//! ports, and the watch that tells it when its direct route or its connection ended.
//!
//! The rendezvous of the first attempt is the key exchange that already happened through the
//! server: its stamped plan is the plan. Every later attempt meets the peer on the coordination
//! endpoint first (`RETRY_RENDEZVOUS`), as the campaign's retries do, so both ends punch in step.
//!
//! What the campaign shows a legacy pair's application, the manager shows a managed one: each
//! attempt's outcome on the path cell and to the kernel (`NodeResult::PeerPathOutcome`), the
//! cell's `upgrading` while a P2P stage runs, and `PathControl::upgrade` from either end trying
//! the plan again on both.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::proto::outbound_sender::UnboundedSender;
use citadel_crypt::ratchets::Ratchet;
use citadel_io::tokio::sync::mpsc;
use citadel_link::{
    BufferMode, Clock, Fut, LinkCore, LinkEvent, LinkInput, LossCause, PathPlan, RendezvousVia,
    RouteId, ShutdownReason, StableHandle, StageFailure,
};
use citadel_wire::nat_class::NatClass;

use super::establisher::P2pEstablisher;
use super::handles::{P2pChannel, P2pTarget};
use crate::proto::link::manager::ports::LinkPorts;
use crate::proto::link::manager::{RobustConnectionManager, ShellInput};
use crate::proto::misc::platform_ops::PlatformOps;
use crate::proto::node_result::NodeResult;
use crate::proto::peer::coordination::RETRY_RENDEZVOUS;
use crate::proto::peer::p2p_outcome::PeerPathOutcome;
use crate::proto::peer::p2p_path::{P2pPath, P2pPathCell};
use crate::proto::peer::p2p_rearm;
use crate::proto::remote::Ticket;
use netbeam::sync::network_endpoint::NetworkEndpoint;

/// Where a pair's path outcomes go: its path cell and its session's kernel.
pub(crate) struct OutcomeSink<R: Ratchet> {
    pub(crate) cell: P2pPathCell,
    pub(crate) kernel_tx: UnboundedSender<NodeResult<R>>,
    pub(crate) session_cid: Option<u64>,
    pub(crate) connection_id: Ticket,
    /// The peer's NAT from the key exchange, for an attempt that opened no path.
    pub(crate) peer_nat: NatClass,
}

/// The pair's ports.
pub(crate) struct P2pPorts<R: Ratchet> {
    app: NetworkEndpoint,
    plan: PathPlan,
    met_once: AtomicBool,
    peer_cid: u64,
    rebinder: crate::proto::misc::local_rebind::LocalRebinder,
    sink: OutcomeSink<R>,
}

impl<R: Ratchet> LinkPorts for P2pPorts<R> {
    fn rendezvous(
        &self,
        attempt: u32,
        _via: RendezvousVia,
    ) -> Fut<'_, Result<PathPlan, StageFailure>> {
        Box::pin(async move {
            // The first attempt's rendezvous was the key exchange.
            if !self.met_once.swap(true, Ordering::SeqCst) {
                return Ok(self.plan.clone());
            }
            log::trace!(target: "citadel", "P2P link to {}: attempt {attempt} meets the peer", self.peer_cid);
            self.app
                .on(RETRY_RENDEZVOUS)
                .sync()
                .await
                .map(|_| self.plan.clone())
                .map_err(|_| StageFailure::Signalling)
        })
    }

    fn rebind(&self, _route: RouteId) -> Fut<'_, bool> {
        // Every client-role QUIC endpoint moves to a fresh socket (`quic_rebind`).
        // A route rebound when something moved and nothing failed to.
        let rebound = self
            .rebinder
            .rebind_local()
            .is_ok_and(|report| !report.rebound.is_empty() && report.failed.is_empty());
        Box::pin(async move { rebound })
    }

    fn probe(&self) -> Fut<'_, bool> {
        // A P2P link carries no probe of its own: the relay lives while C2S does.
        Box::pin(async { true })
    }

    fn fall_back_to_relay(&self) {
        // The route's own end already moved the connection onto the relay
        // (`fall_back_to_server_relay`, `link::p2p::stream_end`); the core learnt of it from there.
    }

    fn report(&self, event: LinkEvent) {
        log::info!(target: "citadel", "P2P link to {}: {event:?}", self.peer_cid);
        if let LinkEvent::Path(outcome) = event {
            self.sink.publish(&outcome);
        }
    }

    fn buffer(&self, _mode: BufferMode) {
        // The relay carries the channel whenever no P2P route does: nothing is held (the outbox
        // that makes Hold meaningful is lane L4's).
    }
}

impl<R: Ratchet> OutcomeSink<R> {
    /// One attempt's outcome, published as the campaign publishes its own: on the cell, then to
    /// the kernel. An attempt that attached no P2P route ends the cell's `upgrading`; the next
    /// re-arm (or an upgrade asked for) starts it again.
    fn publish(&self, outcome: &citadel_link::PathAttemptOutcome) {
        let Some(outcome) = super::outcome::peer_outcome(outcome, self.peer_nat) else {
            return;
        };
        let attached = outcome.path != P2pPath::ServerRelay;
        self.cell.record_outcome(outcome.clone());
        if !attached {
            self.cell.stop_upgrading();
        }
        let Some(session_cid) = self.session_cid else {
            return;
        };
        let event = NodeResult::PeerPathOutcome(PeerPathOutcome {
            session_cid,
            connection_id: Some(self.connection_id),
            outcome,
        });
        if self.kernel_tx.unbounded_send(event).is_err() {
            log::trace!(target: "citadel", "Kernel gone before a path outcome could be delivered");
        }
    }
}

/// Tells the manager what the connection's path cell shows: a lost P2P route, or the end of
/// the connection.
async fn watch<E: citadel_link::LinkEstablisher>(
    cell: P2pPathCell,
    inbox: mpsc::UnboundedSender<ShellInput<E>>,
) {
    let mut rx = cell.subscribe();
    let mut was_p2p = false;
    loop {
        let status = *rx.borrow_and_update();
        if status.closed {
            break;
        }
        let p2p = status.path != P2pPath::ServerRelay;
        if was_p2p && !p2p {
            // A route given up on purpose (`link::p2p::release`) is not healed.
            let cause = if cell.release_slot().take() {
                LossCause::Released
            } else {
                LossCause::RouteLost
            };
            if inbox.send(ShellInput::LiveLost(cause)).is_err() {
                return;
            }
        }
        was_p2p = p2p;
        if rx.changed().await.is_err() {
            break;
        }
    }
    let _ = inbox.send(ShellInput::Core(LinkInput::Shutdown {
        reason: ShutdownReason::Shutdown,
    }));
}

/// Carries `PathControl::upgrade` to the manager on both ends: each end waits in one
/// `net_select` on the coordination endpoint (`PARKED`, as a parked campaign does), so whichever
/// application asks wakes both, and both managers try the plan again together. Never returns: a
/// failed endpoint ends the connection, and the manager with it.
async fn carry_upgrades<E: citadel_link::LinkEstablisher>(
    app: NetworkEndpoint,
    cell: P2pPathCell,
    inbox: mpsc::UnboundedSender<ShellInput<E>>,
) {
    while p2p_rearm::park(&app, cell.rearm()).await {
        // The UDP mode a recovery restores is the connection's own (`LinkSettings::udp_mode`).
        let _ = cell.rearm().take_udp();
        if inbox
            .send(ShellInput::Core(LinkInput::UpgradeRequested))
            .is_err()
        {
            break;
        }
    }
    std::future::pending::<()>().await
}

/// Runs the pair's manager until the connection ends.
pub(crate) async fn run_managed<R: Ratchet, T: PlatformOps>(
    core: LinkCore,
    establisher: P2pEstablisher<R, T>,
    ports: P2pPorts<R>,
    clock: Arc<dyn Clock>,
    channel: P2pChannel<R>,
    cell: P2pPathCell,
) {
    let (tx, rx) = mpsc::unbounded_channel();
    let peer_cid = establisher.ctx.peer_cid;
    let app = ports.app.clone();
    let cut = super::release::cut_route(establisher.ctx.clone());
    let handle = Arc::new(StableHandle::new(channel));
    let manager = RobustConnectionManager::new(
        core,
        Arc::new(establisher),
        Arc::new(ports),
        clock,
        P2pTarget { peer_cid },
        handle,
        rx,
    );
    spawn!(watch(cell.clone(), tx.clone()));
    citadel_io::tokio::select! {
        _ = manager.run() => {}
        _ = carry_upgrades(app.clone(), cell.clone(), tx) => {}
        never = super::release::carry_releases(app, cell, cut) => match never {},
    }
    log::trace!(target: "citadel", "P2P link manager for peer {peer_cid} ended");
}

impl<R: Ratchet> P2pPorts<R> {
    pub(crate) fn new(
        app: NetworkEndpoint,
        plan: PathPlan,
        peer_cid: u64,
        rebinder: crate::proto::misc::local_rebind::LocalRebinder,
        sink: OutcomeSink<R>,
    ) -> Self {
        P2pPorts {
            app,
            plan,
            met_once: AtomicBool::new(false),
            peer_cid,
            rebinder,
            sink,
        }
    }
}
