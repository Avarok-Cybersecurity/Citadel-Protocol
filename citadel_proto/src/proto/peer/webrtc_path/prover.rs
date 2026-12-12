//! Drives a candidate through [`direct_probe`](crate::proto::peer::direct_probe): it becomes the
//! connection's route only once a sealed probe has gone over it and back, and a route that stops
//! delivering (probes or message acks time out) is demoted to the server relay, which re-sends
//! everything it had not delivered (`fall_back_to_server_relay`, the direct journal).

use citadel_crypt::ratchets::Ratchet;
use citadel_io::time::{sleep, Duration, Instant};
use citadel_io::tokio::sync::{mpsc::UnboundedReceiver, oneshot};
use citadel_io::RngCore;

use super::proof::RouteProof;
use crate::proto::misc::platform_ops::PlatformOps;
use crate::proto::peer::direct_probe::{DirectPathPolicy, DirectProbe, ProbeStep};
use crate::proto::peer::direct_probe_link::{forget, send_probe};
use crate::proto::peer::p2p_conn_handler::DirectP2PRemote;
use crate::proto::peer::p2p_outcome::StageFailure;
use crate::proto::peer::p2p_path::P2pRoute;
use crate::proto::session::CitadelSession;

/// A candidate, or the route it became: where it is, and how its answers and its end arrive.
pub(super) struct ProbedRoute {
    pub(super) peer_cid: u64,
    pub(super) session_cid: u64,
    pub(super) route_id: u64,
    pub(super) path: P2pRoute,
    pub(super) proof: RouteProof,
    pub(super) answers: UnboundedReceiver<u64>,
    /// Resolves when the stream's task ends (its channel closed, or the route was dropped).
    pub(super) ended: oneshot::Receiver<()>,
}

/// How often the prober looks at the clock: a quarter of the probe interval keeps every
/// threshold within a quarter interval of its configured value.
fn tick(policy: DirectPathPolicy) -> Duration {
    policy.probe_interval / 4
}

fn first_nonce(proof: &RouteProof) -> u64 {
    proof.first_nonce(citadel_io::thread_rng().next_u64())
}

/// Probes the candidate `remote` until its probe comes back, then makes it the connection's
/// route and keeps watching it. Without an answer within the probe timeout the candidate is
/// dropped (closing its channel) and traffic stays on the relay.
pub(super) async fn promote_when_proven<R: Ratchet, T: PlatformOps>(
    session: &CitadelSession<R, T>,
    remote: DirectP2PRemote,
    mut route: ProbedRoute,
) -> Result<(), StageFailure> {
    let started = Instant::now();
    let probe = DirectProbe::new(
        session.direct_path,
        first_nonce(&route.proof),
        Duration::ZERO,
    );
    let promoted = match prove(session, probe, &mut route, started).await {
        Ok(probe) => attach(session, remote, &route).map(|()| probe),
        Err(failure) => Err(failure),
    };
    match promoted {
        Ok(probe) => {
            log::info!(target: "citadel", "[WebRTC P2P] a probe to {} came back over the data channel; it now carries the connection", route.peer_cid);
            spawn!(watch(session.clone(), probe, route, started));
            Ok(())
        }
        Err(failure) => {
            forget(
                &mut inner_mut_state!(session.state_container),
                route.peer_cid,
                route.route_id,
            );
            Err(failure)
        }
    }
}

/// Probes until one comes back, and gives the prober on.
async fn prove<R: Ratchet, T: PlatformOps>(
    session: &CitadelSession<R, T>,
    mut probe: DirectProbe,
    route: &mut ProbedRoute,
    started: Instant,
) -> Result<DirectProbe, StageFailure> {
    let policy = session.direct_path;
    // The first probe goes out at once: until it is back, a call waits on the relay.
    let mut wait = Duration::ZERO;
    loop {
        let step = citadel_io::tokio::select! {
            Some(nonce) = route.answers.recv() => probe.on_answer(nonce, started.elapsed()),
            _ = &mut route.ended => {
                log::warn!(target: "citadel", "[WebRTC P2P] the data channel to {} ended before its probe came back", route.peer_cid);
                return Err(StageFailure::AttachFailed);
            }
            _ = sleep(wait) => probe.on_tick(started.elapsed(), None),
        };
        wait = tick(policy);
        match step {
            ProbeStep::Probe(nonce) => {
                let state = inner_state!(session.state_container);
                let _ = send_probe(&state, route.peer_cid, route.route_id, nonce);
            }
            ProbeStep::Promote => return Ok(probe),
            ProbeStep::Abandon => {
                log::warn!(target: "citadel", "[WebRTC P2P] no probe to {} came back over the data channel within {:?}; closing it, staying on the relay", route.peer_cid, policy.probe_timeout);
                return Err(StageFailure::ProbeFailed);
            }
            ProbeStep::Wait | ProbeStep::Demote(_) => {}
        }
    }
}

fn attach<R: Ratchet, T: PlatformOps>(
    session: &CitadelSession<R, T>,
    remote: DirectP2PRemote,
    route: &ProbedRoute,
) -> Result<(), StageFailure> {
    let mut state = inner_mut_state!(session.state_container);
    state
        .insert_direct_p2p_connection(remote, route.peer_cid, route.session_cid, None)
        .map_err(|err| {
            log::warn!(target: "citadel", "[WebRTC P2P] a proven data channel could not be attached: {err}");
            StageFailure::AttachFailed
        })?;
    let endpoint = state
        .active_virtual_connections
        .get(&route.peer_cid)
        .and_then(|vconn| vconn.endpoint_container.as_ref())
        .ok_or(StageFailure::SessionGone)?;
    let is_current = endpoint
        .direct_p2p_remote
        .as_ref()
        .is_some_and(|remote| remote.route_id == route.route_id);
    if is_current {
        endpoint.p2p_path.set(route.path);
    }
    Ok(())
}

/// Watches a promoted route until it ends or stops delivering, then demotes it.
async fn watch<R: Ratchet, T: PlatformOps>(
    session: CitadelSession<R, T>,
    mut probe: DirectProbe,
    mut route: ProbedRoute,
    started: Instant,
) {
    let policy = session.direct_path;
    loop {
        let step = citadel_io::tokio::select! {
            Some(nonce) = route.answers.recv() => probe.on_answer(nonce, started.elapsed()),
            _ = &mut route.ended => break,
            _ = sleep(tick(policy)) => {
                let oldest = inner_state!(session.state_container)
                    .direct_journal_for(route.peer_cid)
                    .and_then(|journal| journal.lock().oldest_wait(Instant::now()));
                probe.on_tick(started.elapsed(), oldest)
            }
        };
        match step {
            ProbeStep::Probe(nonce) => {
                let state = inner_state!(session.state_container);
                if !send_probe(&state, route.peer_cid, route.route_id, nonce) {
                    break;
                }
            }
            ProbeStep::Demote(reason) => {
                log::warn!(target: "citadel", "[WebRTC P2P] the data channel to {} stopped delivering ({reason:?}); demoting it to the relay", route.peer_cid);
                let _ = inner_mut_state!(session.state_container)
                    .fall_back_to_server_relay(route.peer_cid, route.route_id);
                break;
            }
            ProbeStep::Wait | ProbeStep::Promote | ProbeStep::Abandon => {}
        }
    }
    forget(
        &mut inner_mut_state!(session.state_container),
        route.peer_cid,
        route.route_id,
    );
}
