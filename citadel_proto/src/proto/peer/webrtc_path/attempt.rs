//! One attempt at a WebRTC path, from the first description to a proven route.

use std::future::Future;
use std::io;

use citadel_crypt::ratchets::Ratchet;
use citadel_io::time::{timeout, Instant};
use citadel_types::proto::timing::P2P_STAGE_TIMEOUT;
use citadel_types::proto::{SessionSecuritySettings, UdpMode};
use citadel_wire::udp_traversal::webrtc_types::RtcRole;
use netbeam::sync::network_endpoint::NetworkEndpoint;

use super::candidate::{carry_candidate, CandidateFacts};
use super::end::{EndSpec, OpenedPath, WebRtcEnd};
use super::proof::PeerProof;
use super::signalling::Signalling;
use crate::proto::misc::platform_ops::PlatformOps;
use crate::proto::peer::coordination::WEBRTC_READY;
use crate::proto::peer::p2p_ice_plan::{ice_plan, IcePlan};
use crate::proto::peer::p2p_outcome::{tried, AttemptReport, PathStage, StageFailure};
use crate::proto::peer::p2p_path::P2pRoute;
use crate::proto::peer::p2p_plan::P2pPlan;
use crate::proto::peer::peer_layer::PeerConnectionType;
use crate::proto::remote::Ticket;
use crate::proto::session::CitadelSession;

pub(crate) struct WebRtcAttempt<R: Ratchet, T: PlatformOps> {
    pub(crate) session: CitadelSession<R, T>,
    pub(crate) peer_connection_type: PeerConnectionType,
    pub(crate) ticket: Ticket,
    pub(crate) app: NetworkEndpoint,
    pub(crate) peer_cid: u64,
    pub(crate) role: RtcRole,
    pub(crate) udp_mode: UdpMode,
    pub(crate) security: SessionSecuritySettings,
    pub(crate) peer_proof: PeerProof,
}

impl<R: Ratchet, T: PlatformOps> WebRtcAttempt<R, T> {
    /// Runs the attempt on the end `open` gives for what the plan allows, and reports it. ICE
    /// punches and relays in one exchange, so it is one stage: the one whose route it made, or on
    /// failure the one it was allowed to make.
    pub(crate) async fn run<E, F>(
        self,
        plan: &P2pPlan,
        now: std::time::SystemTime,
        open: impl FnOnce(EndSpec, IcePlan) -> F,
    ) -> AttemptReport
    where
        E: WebRtcEnd,
        F: Future<Output = io::Result<E>>,
    {
        let started = Instant::now();
        let peer_cid = self.peer_cid;
        let (relay_only, result) = match ice_plan(plan, now) {
            None => {
                log::warn!(target: "citadel", "only a relay may connect to peer {peer_cid} and none is usable; staying on the server relay");
                (true, Err(StageFailure::AllocationFailed))
            }
            Some(ice) => {
                let relay_only = ice.relay_only;
                let spec = EndSpec {
                    role: self.role,
                    unreliable: matches!(self.udp_mode, UdpMode::Enabled),
                };
                let opening = open(spec, ice);
                (relay_only, self.connect(spec, relay_only, opening).await)
            }
        };
        let relayed = match result {
            Ok(route) => matches!(route, P2pRoute::Turn { .. }),
            Err(_) => relay_only,
        };
        let stage = match relayed {
            true => PathStage::Turn,
            false => PathStage::Direct,
        };
        AttemptReport {
            stages: vec![tried(stage, result.map(|_| ()), started.elapsed())],
            route: result.ok(),
        }
    }

    async fn connect<E: WebRtcEnd, F>(
        self,
        spec: EndSpec,
        relay_only: bool,
        open: F,
    ) -> Result<P2pRoute, StageFailure>
    where
        F: Future<Output = io::Result<E>>,
    {
        let Self {
            session,
            peer_connection_type,
            ticket,
            app,
            peer_cid,
            role,
            security,
            peer_proof,
            udp_mode: _,
        } = self;
        let mut signalling =
            Signalling::open(session.clone(), peer_connection_type, ticket, peer_cid);
        let meeting = async {
            // A description that arrives before its receiver listens is dropped, so both wait
            // until both do. A browser from before this topic starts at once.
            if peer_proof == PeerProof::Certificates {
                app.on(WEBRTC_READY).sync().await.map_err(|err| {
                    log::warn!(target: "citadel", "[WebRTC P2P] peer {peer_cid} could not be met: {err}");
                    StageFailure::Signalling
                })?;
            }
            signalling.meet(spec, relay_only, open).await.map_err(|err| {
                log::warn!(target: "citadel", "[WebRTC P2P] no path to {peer_cid}: {err}; staying on the server relay");
                StageFailure::PunchFailed
            })
        };
        let met = timeout(P2P_STAGE_TIMEOUT, meeting).await;
        let opened: OpenedPath<E::Stream> = match met {
            Ok(opened) => opened?,
            Err(_) if !signalling.heard() => {
                log::warn!(target: "citadel", "[WebRTC P2P] peer {peer_cid} sent no description within {P2P_STAGE_TIMEOUT:?}; staying on the server relay");
                return Err(StageFailure::PeerUnmet);
            }
            Err(_) => {
                log::warn!(target: "citadel", "[WebRTC P2P] no path to {peer_cid} within {P2P_STAGE_TIMEOUT:?}; staying on the server relay");
                return Err(StageFailure::Timeout);
            }
        };
        drop(signalling);
        let route = opened.route;
        let facts = CandidateFacts {
            peer_cid,
            ticket,
            from_listener: role == RtcRole::Responder,
            security,
            peer_proof,
        };
        carry_candidate(session, opened, facts).await?;
        Ok(route)
    }
}
