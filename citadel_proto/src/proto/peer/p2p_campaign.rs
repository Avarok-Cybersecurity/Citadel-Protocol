//! The background campaign that moves a peer connection off the server relay.
//!
//! A peer connection is usable the moment both peers hold the keys: its traffic rides the
//! Citadel server relay, end-to-end encrypted, from the first message. The application gets its
//! `PeerChannel` then, and never waits for NAT traversal. This campaign runs beside it: it hole
//! punches (and tries TURN when configured), and when a P2P route attaches, the channel upgrades
//! in place — routing is decided per packet, and both routes feed one ordered channel.
//!
//! **Releasing the channel.** A message the initiator sends right after its channel exists can
//! overtake the receiver's key-exchange stage on the way through the server; the receiver, with
//! no virtual connection yet, would drop it, and the ordered channel would wait for it forever.
//! So the receiver (whose peer already has its virtual connection) releases at once, and the
//! initiator releases on proof that the receiver's exists: the receiver's registration greeting on
//! the relayed coordination endpoint, which it sends only after creating it.
//!
//! **Losing the route.** When a P2P route ends while the connection is live, traffic falls back to
//! the relay (see `fall_back_to_server_relay`) and the campaign retries, bounded: at most
//! [`RECOVERY_ATTEMPTS`] attempts, waiting [`RECOVERY_BACKOFF`] before the first and doubling up
//! to [`RECOVERY_BACKOFF_MAX`]. That wait is the hysteresis: a path that keeps failing is retried
//! ever less often and then left on the relay. A route that stayed up for [`STABLE_ROUTE`] earns a
//! fresh budget. Both peers run the same schedule and meet on the coordination endpoint before
//! each retry; a peer that does not arrive within [`RENDEZVOUS_TIMEOUT`] ends the campaign.
//!
//! **Giving up is not for life**: out of retries (or after a
//! first attempt that failed), the campaign parks on the coordination endpoint until either
//! application calls `PeerChannel::upgrade`, then retries with a fresh budget. The two peers agree
//! on every retry at its rendezvous (see `p2p_rearm`), so they give up, park and re-arm together.
//!
//! The campaign's state is published on the connection's [`P2pPathCell`], which is what
//! `PeerChannel::ensure_direct` follows. Every attempt's outcome (see `p2p_outcome`) is published
//! there too, and sent to the kernel.

use crate::proto::peer::coordination::COORDINATION_WIRE;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use citadel_crypt::ratchets::Ratchet;
use citadel_io::time::Instant;
use citadel_io::tokio::sync::oneshot;
use citadel_types::proto::{SessionSecuritySettings, UdpMode};
use netbeam::sync::network_endpoint::NetworkEndpoint;
use netbeam::sync::RelativeNodeType;

use crate::proto::misc::platform_ops::PlatformOps;
use crate::proto::node_result::NodeResult;
use crate::proto::peer::hole_punch_compat_sink_stream::ReliableOrderedCompatStream;
use crate::proto::peer::p2p_outcome::{
    OutcomeContext, PathAttemptOutcome, PeerPathOutcome, StageFailure,
};
use crate::proto::peer::p2p_path::CampaignEndGuard;
use crate::proto::peer::p2p_plan::P2pPlan;
use crate::proto::peer::p2p_rearm;
use crate::proto::peer::p2p_release;
use crate::proto::peer::p2p_retry::{wait_for_shared_fall_back, Retry, RetryEnd, Schedule};
use crate::proto::peer::peer_crypt::PeerNatInfo;
use crate::proto::peer::peer_layer::PeerConnectionType;
use crate::proto::peer::webrtc_path::transports::{self, DirectTransports, PathTransport};
use crate::proto::remote::Ticket;
use crate::proto::session::CitadelSession;

/// How long the initiator waits for the receiver's registration greeting before releasing its
/// channel anyway (the receiver never registered: it lost a dual-connect race). The channel then
/// works as it always did; only the campaign is skipped.
pub(crate) const REGISTER_TIMEOUT: Duration = Duration::from_secs(15);
/// Retries after a P2P route is lost, before the connection stays on the relay.
pub(crate) const RECOVERY_ATTEMPTS: u32 = 3;
/// Wait before the first retry; doubles per retry.
pub(crate) const RECOVERY_BACKOFF: Duration = Duration::from_secs(2);
pub(crate) const RECOVERY_BACKOFF_MAX: Duration = Duration::from_secs(60);
/// A route that stayed up this long resets the retry budget and backoff.
pub(crate) const STABLE_ROUTE: Duration = Duration::from_secs(300);
/// How long a retry waits for the peer to meet it on the coordination endpoint.
pub(crate) const RENDEZVOUS_TIMEOUT: Duration = citadel_types::proto::timing::P2P_STAGE_TIMEOUT;

pub(crate) struct Campaign<R: Ratchet, T: PlatformOps> {
    pub(crate) session: CitadelSession<R, T>,
    pub(crate) peer_connection_type: PeerConnectionType,
    pub(crate) ticket: Ticket,
    pub(crate) peer_nat_info: PeerNatInfo,
    pub(crate) channel_signal: NodeResult<R>,
    pub(crate) hole_punch_compat_stream: ReliableOrderedCompatStream<R>,
    pub(crate) endpoint_ratchet: R,
    pub(crate) peer_cid: u64,
    pub(crate) sync_instant: Instant,
    pub(crate) node_type: RelativeNodeType,
    pub(crate) udp_mode: UdpMode,
    pub(crate) session_security_settings: SessionSecuritySettings,
    /// Fires (by being dropped) when the connection attempt this campaign belongs to is
    /// superseded or the session shuts down.
    pub(crate) cancel_rx: oneshot::Receiver<()>,
    pub(crate) plan: P2pPlan,
    /// Whether both NATs are unpredictable (no hole punch can work), as the plan was made from.
    pub(crate) direct_impossible: bool,
    pub(crate) guard: CampaignEndGuard,
    /// What this node can open a direct path on, and the version its peer speaks.
    pub(crate) transports: DirectTransports,
    pub(crate) peer_protocol_version: Option<u32>,
    /// The pair's manager, on a `Managed` node (WIRE-A: used only if the peer is Managed too).
    #[cfg(not(target_family = "wasm"))]
    pub(crate) managed: Option<crate::proto::link::p2p::start::ManagedPair<R, T>>,
}

/// Starts the campaign on its own task: the inbound packet processor that forged the connection
/// must not wait on NAT traversal.
pub(crate) fn spawn<R: Ratchet, T: PlatformOps>(campaign: Campaign<R, T>) {
    spawn!(run(campaign));
}

async fn run<R: Ratchet, T: PlatformOps>(campaign: Campaign<R, T>) {
    let Campaign {
        session,
        peer_connection_type,
        ticket,
        peer_nat_info,
        channel_signal,
        hole_punch_compat_stream,
        endpoint_ratchet,
        peer_cid,
        sync_instant,
        node_type,
        udp_mode,
        session_security_settings,
        cancel_rx,
        plan,
        direct_impossible,
        guard,
        transports,
        peer_protocol_version,
        #[cfg(not(target_family = "wasm"))]
        managed,
    } = campaign;
    let started = Instant::now();
    let cell = guard.cell().clone();
    let connection_id = match &channel_signal {
        NodeResult::PeerChannelCreated(created) => created.channel.connection_id(),
        _ => None,
    };
    let outcomes = OutcomeContext::new(
        peer_cid,
        &plan,
        direct_impossible,
        session.local_nat_type.class(),
        peer_nat_info.peer_nat.class(),
        !transports::can_choose(peer_protocol_version),
    );
    let session_cid = session.session_cid.get();
    let weak_session = session.as_weak();
    let kernel_tx = session.kernel_tx.clone();
    drop(session);
    let attempts = AtomicU32::new(0);
    let next_attempt = || attempts.fetch_add(1, Ordering::Relaxed) + 1;
    let publish = |outcome: PathAttemptOutcome| {
        log::info!(target: "citadel", "P2P attempt {} to peer {peer_cid}: {:?} ({:?})", outcome.attempt, outcome.path, outcome.stages);
        cell.record_outcome(outcome.clone());
        let Some(session_cid) = session_cid else {
            return;
        };
        let event = NodeResult::PeerPathOutcome(PeerPathOutcome {
            session_cid,
            connection_id,
            outcome,
        });
        if kernel_tx.unbounded_send(event).is_err() {
            log::trace!(target: "citadel", "Kernel gone before a path outcome for peer {peer_cid} could be delivered");
        }
    };

    let body = async {
        let release = |signal: NodeResult<R>| {
            if kernel_tx.unbounded_send(signal).is_err() {
                log::warn!(target: "citadel", "Kernel gone before the channel to peer {peer_cid} could be delivered");
            }
        };
        let register = citadel_io::time::timeout(
            REGISTER_TIMEOUT,
            NetworkEndpoint::register(node_type, hole_punch_compat_stream, COORDINATION_WIRE),
        );
        let app = match node_type {
            RelativeNodeType::Receiver => {
                release(channel_signal);
                register.await
            }
            RelativeNodeType::Initiator => {
                let registered = register.await;
                release(channel_signal);
                registered
            }
        };
        let app = match app {
            Ok(Ok(app)) => app,
            Ok(Err(err)) => {
                log::warn!(target: "citadel", "Coordination endpoint for peer {peer_cid} failed to register ({err}); staying on the server relay");
                publish(outcomes.unmet(
                    next_attempt(),
                    StageFailure::Signalling,
                    started.elapsed(),
                ));
                return;
            }
            Err(_) => {
                log::warn!(target: "citadel", "Coordination endpoint for peer {peer_cid} did not register within {REGISTER_TIMEOUT:?}; staying on the server relay");
                publish(outcomes.unmet(next_attempt(), StageFailure::Timeout, started.elapsed()));
                return;
            }
        };
        #[cfg(not(target_family = "wasm"))]
        let handed_over =
            crate::proto::link::p2p::start::hand_over(managed, &app, peer_protocol_version).await;
        // A browser node has no P2P manager: it takes part in the exchange as Legacy (WIRE-A), so
        // a native peer is never left waiting on the topic.
        #[cfg(target_family = "wasm")]
        let handed_over =
            crate::proto::link::p2p::agree::agree_mode(&app, false, peer_protocol_version).await;
        if handed_over {
            return;
        }
        let transport = transports::agree(&app, transports, peer_protocol_version).await;
        let Some(transport) = transport else {
            publish(outcomes.unmet(next_attempt(), StageFailure::Signalling, started.elapsed()));
            return;
        };
        if let PathTransport::WebRtc {
            files_on_relay: true,
            ..
        } = transport
        {
            cell.keep_files_on_relay();
        }
        if plan.is_server_only() {
            log::warn!(target: "citadel", "The P2P connection to {peer_cid} has no path to try (the NATs are incompatible and no TURN config was supplied, or the server's path policy allows none): staying server-relayed");
            let none = crate::proto::peer::p2p_outcome::AttemptReport::nothing_attached(vec![]);
            publish(outcomes.outcome(next_attempt(), started.elapsed(), none));
            return;
        }

        let attempt = |sync_instant: Instant, udp_mode: UdpMode, coordinating_since: Instant| {
            let session = CitadelSession::upgrade_weak(&weak_session);
            let app = app.clone();
            let plan = plan.clone();
            let peer_nat_info = peer_nat_info.clone();
            let endpoint_ratchet = endpoint_ratchet.clone();
            let (number, publish, outcomes) = (next_attempt(), &publish, &outcomes);
            async move {
                let Some(session) = session else {
                    return false;
                };
                let coordination = coordinating_since.elapsed();
                let report = T::p2p_hole_punch(
                    session,
                    peer_connection_type,
                    ticket,
                    peer_nat_info,
                    app,
                    endpoint_ratchet,
                    peer_cid,
                    sync_instant,
                    node_type,
                    udp_mode,
                    session_security_settings,
                    plan,
                    transport,
                )
                .await;
                let attached = report.route.is_some();
                publish(outcomes.outcome(number, coordination, report));
                attached
            }
        };

        let slot = cell.rearm();
        let retry = Retry {
            cell: &cell,
            app: &app,
            slot,
            udp_mode,
            peer_cid,
        };
        let mut attached = attempt(sync_instant, udp_mode, started).await;
        let mut schedule = Schedule::fresh(true);
        loop {
            if attached {
                let attached_at = Instant::now();
                let cut = || {
                    if let Some(session) = CitadelSession::upgrade_weak(&weak_session) {
                        let mut state_container = inner_mut_state!(session.state_container);
                        let _ = state_container.cut_direct_route(peer_cid);
                    }
                };
                let fell_back = citadel_io::tokio::select! {
                    fell_back = wait_for_shared_fall_back(&cell, &app, &cut) => fell_back,
                    never = p2p_release::release_when_due(&cell, &cut) => match never {},
                };
                if !fell_back {
                    return;
                }
                if attached_at.elapsed() >= STABLE_ROUTE {
                    schedule = Schedule::fresh(true);
                }
                schedule.wait_first = true;
                // Released: no retry on either side (the peer agrees to the smaller budget).
                if cell.release_slot().take() {
                    schedule.budget = 0;
                }
            } else {
                // Out of attempts: stay on the relay and wait to be re-armed.
                cell.stop_upgrading();
                if !p2p_rearm::park(&app, slot).await {
                    return;
                }
                log::info!(target: "citadel", "P2P campaign for peer {peer_cid} re-armed");
                schedule = Schedule::fresh(false);
            }
            match retry.run(&mut schedule, &attempt).await {
                RetryEnd::Attached => attached = true,
                RetryEnd::Exhausted => attached = false,
                RetryEnd::Unmet { failure, elapsed } => {
                    publish(outcomes.unmet(next_attempt(), failure, elapsed));
                    return;
                }
                RetryEnd::Ended => return,
            }
        }
    };

    citadel_io::tokio::select! {
        _ = body => {}
        _ = cancel_rx => {
            log::trace!(target: "citadel", "P2P campaign for peer {peer_cid} cancelled");
        }
    }
    drop(guard);
}
