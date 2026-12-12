//! A native node's end of a WebRTC path, which it opens to meet a browser.

use std::io;
use std::sync::Arc;
use std::time::SystemTime;

use citadel_crypt::ratchets::Ratchet;
use citadel_wire::exports::tokio_rustls::rustls;
use citadel_wire::stun_servers::StunServers;
use citadel_wire::udp_traversal::webrtc::{
    local_ips, RelaySource, RtcLink, RtcPeer, RtcPeerSpec, RtcReach,
};
use citadel_wire::udp_traversal::webrtc_types::{RtcChannelKind, RtcRoute};

use super::native_rtc_stream::RtcByteStream;
use super::platform_ops::PlatformOps;
use super::udp_internal_interface::{RtcDatagrams, UdpSplittableTypes};
use crate::proto::peer::p2p_ice_plan::IcePlan;
use crate::proto::peer::p2p_outcome::AttemptReport;
use crate::proto::peer::p2p_plan::P2pPlan;
use crate::proto::peer::peer_crypt::IceCandidateData;
use crate::proto::peer::webrtc_path::attempt::WebRtcAttempt;
use crate::proto::peer::webrtc_path::end::{EndSpec, SessionDescription, WebRtcEnd};

/// Before its peer is met, and after.
enum State {
    Gathered(Box<RtcPeer>),
    Linked(RtcLink),
}

pub(super) struct NativeEnd(Option<State>);

async fn reach(
    ice: IcePlan,
    stun_servers: StunServers,
    tls: Arc<rustls::ClientConfig>,
) -> RtcReach {
    let relay = RelaySource {
        servers: ice.relays,
        tls,
    };
    if ice.relay_only {
        return RtcReach::RelayOnly(relay);
    }
    RtcReach::Any {
        local_ips: local_ips().await,
        stun_servers,
        relay: (!relay.servers.is_empty()).then_some(relay),
    }
}

/// Runs `attempt` on this node's own WebRTC connection.
pub(super) async fn run<R: Ratchet, T: PlatformOps>(
    attempt: WebRtcAttempt<R, T>,
    plan: &P2pPlan,
    tls: Arc<rustls::ClientConfig>,
) -> AttemptReport {
    let stun_servers = attempt.session.stun_servers.clone();
    attempt
        .run(plan, SystemTime::now(), |spec: EndSpec, ice| async move {
            let spec = RtcPeerSpec {
                unreliable: spec.unreliable,
                reach: reach(ice, stun_servers, tls).await,
            };
            let peer = RtcPeer::open(spec).await?;
            Ok(NativeEnd(Some(State::Gathered(Box::new(peer)))))
        })
        .await
}

fn out_of_order() -> io::Error {
    io::Error::other("the WebRTC connection is not at this step")
}

/// What a browser sent beside its description, as the lines they are.
fn lines(candidates: Vec<IceCandidateData>) -> Vec<String> {
    candidates.into_iter().map(|c| c.candidate).collect()
}

/// This end's candidates are in the description itself, where every browser reads them.
fn description(sdp: String) -> SessionDescription {
    SessionDescription {
        sdp,
        ice_candidates: vec![],
    }
}

impl NativeEnd {
    fn gathered(&mut self) -> io::Result<RtcPeer> {
        match self.0.take() {
            Some(State::Gathered(peer)) => Ok(*peer),
            _ => Err(out_of_order()),
        }
    }

    fn link(&mut self) -> io::Result<&mut RtcLink> {
        match &mut self.0 {
            Some(State::Linked(link)) => Ok(link),
            _ => Err(out_of_order()),
        }
    }
}

impl WebRtcEnd for NativeEnd {
    type Stream = RtcByteStream;

    async fn create_offer(&mut self) -> io::Result<SessionDescription> {
        match &mut self.0 {
            Some(State::Gathered(peer)) => peer.create_offer().map(description),
            _ => Err(out_of_order()),
        }
    }

    async fn accept_offer(&mut self, offer: SessionDescription) -> io::Result<SessionDescription> {
        let candidates = lines(offer.ice_candidates);
        let (answer, link) = self.gathered()?.accept_offer(&offer.sdp, &candidates)?;
        self.0 = Some(State::Linked(link));
        Ok(description(answer))
    }

    async fn apply_answer(&mut self, answer: SessionDescription) -> io::Result<()> {
        let candidates = lines(answer.ice_candidates);
        let link = self.gathered()?.apply_answer(&answer.sdp, &candidates)?;
        self.0 = Some(State::Linked(link));
        Ok(())
    }

    async fn open_stream(&mut self) -> io::Result<Self::Stream> {
        let channel = self.link()?.open_channel(RtcChannelKind::Reliable).await?;
        Ok(RtcByteStream::new(channel))
    }

    async fn open_datagrams(&mut self) -> io::Result<UdpSplittableTypes> {
        let channel = self
            .link()?
            .open_channel(RtcChannelKind::Unreliable)
            .await?;
        Ok(UdpSplittableTypes::WebRtc(RtcDatagrams::new(channel)))
    }

    async fn route(&mut self) -> io::Result<RtcRoute> {
        self.link()?
            .route()
            .ok_or_else(|| io::Error::other("no channel has opened"))
    }
}
