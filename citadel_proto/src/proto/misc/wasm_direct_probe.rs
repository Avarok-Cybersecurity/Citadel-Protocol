//! Drives a WebRTC data channel through `peer::direct_probe`: a candidate is promoted to the
//! connection's route only once a sealed probe has gone over it and back, and a promoted route
//! that stops delivering (probes or message acks time out) is demoted to the server relay, which
//! re-sends everything it had not delivered (`fall_back_to_server_relay`, the direct journal).

use crate::proto::peer::direct_probe::{DirectProbe, ProbeStep};
use crate::proto::peer::direct_probe_link::send_probe;
use crate::proto::peer::p2p_conn_handler::DirectP2PRemote;
use crate::proto::peer::p2p_outcome::StageFailure;
use crate::proto::peer::p2p_path::P2pRoute;
use crate::proto::session::CitadelSession;
use citadel_io::time::{sleep, Duration, Instant};
use citadel_io::tokio::sync::{mpsc::UnboundedReceiver, oneshot};
use citadel_io::RngCore;

/// What a route under probe needs: where it is, and how its answers and its end arrive.
pub(super) struct ProbedRoute {
    pub(super) peer_cid: u64,
    pub(super) route_id: u64,
    pub(super) answers: UnboundedReceiver<u64>,
    /// Fires when the channel's pump ends (the channel closed, or the route was dropped).
    pub(super) ended: oneshot::Receiver<()>,
}

/// How often the prober looks at the clock: a quarter of the probe interval keeps every
/// threshold within a quarter interval of its configured value.
fn tick(probe: Duration) -> Duration {
    probe / 4
}

/// Probes the candidate `remote` until its probe comes back, then makes it the connection's
/// route and keeps watching it. Without an answer within the probe timeout the candidate is
/// dropped (closing its channel) and traffic stays on the relay.
pub(super) async fn promote_when_proven<
    R: citadel_crypt::ratchets::Ratchet,
    T: super::platform_ops::PlatformOps,
>(
    session: &CitadelSession<R, T>,
    remote: DirectP2PRemote,
    mut route: ProbedRoute,
    path: P2pRoute,
    policy: crate::proto::peer::direct_probe::DirectPathPolicy,
) -> Result<(), StageFailure> {
    let started = Instant::now();
    let mut probe = DirectProbe::new(
        policy,
        citadel_io::wasm::rng::WasmRng.next_u64(),
        Duration::ZERO,
    );
    loop {
        let step = citadel_io::tokio::select! {
            Some(nonce) = route.answers.recv() => probe.on_answer(nonce, started.elapsed()),
            _ = &mut route.ended => {
                log::warn!(target: "citadel", "[WebRTC P2P] the data channel to {} ended before its probe came back", route.peer_cid);
                return Err(StageFailure::AttachFailed);
            }
            _ = sleep(tick(policy.probe_interval)) => probe.on_tick(started.elapsed(), None),
        };
        match step {
            ProbeStep::Probe(nonce) => {
                let _ = send_probe(
                    &inner_state!(session.state_container),
                    route.peer_cid,
                    route.route_id,
                    nonce,
                );
            }
            ProbeStep::Promote => break,
            ProbeStep::Abandon => {
                log::warn!(target: "citadel", "[WebRTC P2P] no probe to {} came back over the data channel within {:?}; closing it, staying on the relay", route.peer_cid, policy.probe_timeout);
                return Err(StageFailure::ProbeFailed);
            }
            ProbeStep::Wait | ProbeStep::Demote(_) => {}
        }
    }

    {
        let mut state = inner_mut_state!(session.state_container);
        let session_cid = session.session_cid.get().unwrap_or(0);
        if let Err(err) =
            state.insert_direct_p2p_connection(remote, route.peer_cid, session_cid, None)
        {
            log::warn!(target: "citadel", "[WebRTC P2P] a proven data channel could not be attached: {err}");
            return Err(StageFailure::AttachFailed);
        }
        if let Some(endpoint) = state
            .active_virtual_connections
            .get(&route.peer_cid)
            .and_then(|vconn| vconn.endpoint_container.as_ref())
        {
            endpoint.p2p_path.set(path);
        }
    }
    log::info!(target: "citadel", "[WebRTC P2P] a probe to {} came back over the data channel; it now carries the connection", route.peer_cid);
    spawn!(watch(
        session.clone(),
        probe,
        route,
        started,
        policy.probe_interval
    ));
    Ok(())
}

/// Watches a promoted route until it ends or stops delivering, then demotes it.
async fn watch<R: citadel_crypt::ratchets::Ratchet, T: super::platform_ops::PlatformOps>(
    session: CitadelSession<R, T>,
    mut probe: DirectProbe,
    mut route: ProbedRoute,
    started: Instant,
    probe_interval: Duration,
) {
    loop {
        let step = citadel_io::tokio::select! {
            Some(nonce) = route.answers.recv() => probe.on_answer(nonce, started.elapsed()),
            _ = &mut route.ended => return,
            _ = sleep(tick(probe_interval)) => {
                let oldest = inner_state!(session.state_container)
                    .direct_journal_for(route.peer_cid)
                    .and_then(|journal| journal.lock().oldest_wait(Instant::now()));
                probe.on_tick(started.elapsed(), oldest)
            }
        };
        match step {
            ProbeStep::Probe(nonce) => {
                if !send_probe(
                    &inner_state!(session.state_container),
                    route.peer_cid,
                    route.route_id,
                    nonce,
                ) {
                    return;
                }
            }
            ProbeStep::Demote(reason) => {
                log::warn!(target: "citadel", "[WebRTC P2P] the data channel to {} stopped delivering ({reason:?}); demoting it to the relay", route.peer_cid);
                let _ = inner_mut_state!(session.state_container)
                    .fall_back_to_server_relay(route.peer_cid, route.route_id);
                return;
            }
            ProbeStep::Wait | ProbeStep::Promote | ProbeStep::Abandon => {}
        }
    }
}
