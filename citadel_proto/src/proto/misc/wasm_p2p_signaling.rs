//! WebRTC SDP/ICE signaling legs of the WASM P2P hole punch. Split out of `wasm_p2p.rs`
//! (exact piecewise copy) to respect the file-size limit.
//!
//! The legs speak only to the node's [`RtcHost`], never to `RtcPeerConnection` itself, so they
//! run the same whether the connection lives in this realm or on a page a Worker reaches.
//!
//! When `udp_mode` is enabled both legs also open the pre-negotiated unordered DataChannel that
//! backs the UDP subsystem; its failure is non-fatal (the peer link simply runs TCP-only).

use super::wasm_io::IceServerConfig;
use super::wasm_rtc_host::{
    RtcChannel, RtcChannelKind, RtcHost, RtcPeer, RtcPeerSpec, RtcRole, RtcRoute,
    SessionDescription,
};
use crate::proto::peer::p2p_path::P2pRoute;
use crate::proto::peer::peer_crypt::WebRtcSignalingPayload;
use citadel_types::proto::UdpMode;

/// Bound on how long the unordered DataChannel may take to open after the reliable one did.
const UDP_DATACHANNEL_OPEN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

pub(super) struct EstablishedChannels {
    pub reliable: RtcChannel,
    pub unreliable: Option<RtcChannel>,
    pub route: P2pRoute,
}

/// What both legs open a peer connection with.
pub(super) struct IceExchange {
    pub servers: Vec<IceServerConfig>,
    pub relay_only: bool,
    pub udp_mode: UdpMode,
}

type Signaling<'a> = &'a dyn Fn(WebRtcSignalingPayload) -> Result<(), crate::error::NetworkError>;
type SignalRx = citadel_io::tokio::sync::mpsc::UnboundedReceiver<WebRtcSignalingPayload>;

fn open_peer(
    host: &dyn RtcHost,
    ice: &IceExchange,
    role: RtcRole,
) -> std::io::Result<Box<dyn RtcPeer>> {
    let spec = RtcPeerSpec {
        ice_servers: ice.servers.clone(),
        role,
        unreliable: matches!(ice.udp_mode, UdpMode::Enabled),
    };
    match ice.relay_only {
        true => host.create_relay_only_peer(spec),
        false => host.create_peer(spec),
    }
}

/// The channels of a connected `peer`, and the route under them. A relay-only exchange that came
/// out direct is refused: its host did not honour the rule, and the peer must not be used.
async fn establish(peer: &dyn RtcPeer, ice: &IceExchange) -> std::io::Result<EstablishedChannels> {
    let reliable = peer.open_channel(RtcChannelKind::Reliable).await?;
    let unreliable = await_udp_channel_open(peer, ice.udp_mode).await;
    let route = match peer.route().await {
        Ok(RtcRoute::Relayed { both }) => P2pRoute::Turn { relayed_both: both },
        Ok(RtcRoute::Direct) if ice.relay_only => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "the browser connected directly although only a relay was allowed",
            ))
        }
        Ok(RtcRoute::Direct) => P2pRoute::Direct,
        Err(err) => {
            log::warn!(target: "citadel", "the WebRTC route is unknown ({err}); reported as what the attempt allowed");
            match ice.relay_only {
                true => P2pRoute::Turn {
                    relayed_both: false,
                },
                false => P2pRoute::Direct,
            }
        }
    };
    Ok(EstablishedChannels {
        reliable,
        unreliable,
        route,
    })
}

async fn await_udp_channel_open(peer: &dyn RtcPeer, udp_mode: UdpMode) -> Option<RtcChannel> {
    if matches!(udp_mode, UdpMode::Disabled) {
        return None;
    }
    match citadel_io::time::timeout(
        UDP_DATACHANNEL_OPEN_TIMEOUT,
        peer.open_channel(RtcChannelKind::Unreliable),
    )
    .await
    {
        Ok(Ok(channel)) => Some(channel),
        Ok(Err(err)) => {
            log::warn!(target: "citadel", "WebRTC UDP DataChannel failed to open ({err}); continuing TCP-only");
            None
        }
        Err(_) => {
            log::warn!(target: "citadel", "WebRTC UDP DataChannel open timed out; continuing TCP-only");
            None
        }
    }
}

async fn next_signal(sig_rx: &mut SignalRx) -> std::io::Result<WebRtcSignalingPayload> {
    sig_rx.recv().await.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::ConnectionAborted,
            "signaling channel closed",
        )
    })
}

fn signal(send_signaling: Signaling<'_>, payload: WebRtcSignalingPayload) -> std::io::Result<()> {
    send_signaling(payload).map_err(|e| std::io::Error::other(e.to_string()))
}

/// Initiator: create offer, send it, wait for answer, open DataChannel(s).
pub(super) async fn hole_punch_initiator(
    host: &dyn RtcHost,
    ice: &IceExchange,
    send_signaling: Signaling<'_>,
    sig_rx: &mut SignalRx,
) -> std::io::Result<EstablishedChannels> {
    let peer = open_peer(host, ice, RtcRole::Initiator)?;
    let offer = peer.create_offer().await?;
    signal(
        send_signaling,
        WebRtcSignalingPayload::Offer {
            sdp: offer.sdp,
            ice_candidates: offer.ice_candidates,
        },
    )?;

    match next_signal(sig_rx).await? {
        WebRtcSignalingPayload::Answer {
            sdp,
            ice_candidates,
        } => {
            peer.apply_answer(SessionDescription {
                sdp,
                ice_candidates,
            })
            .await?;
        }
        _ => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "expected Answer, got Offer",
            ));
        }
    }

    establish(peer.as_ref(), ice).await
}

/// Responder: wait for offer, create answer, send it, accept DataChannel(s).
pub(super) async fn hole_punch_responder(
    host: &dyn RtcHost,
    ice: &IceExchange,
    send_signaling: Signaling<'_>,
    sig_rx: &mut SignalRx,
) -> std::io::Result<EstablishedChannels> {
    let offer = match next_signal(sig_rx).await? {
        WebRtcSignalingPayload::Offer {
            sdp,
            ice_candidates,
        } => SessionDescription {
            sdp,
            ice_candidates,
        },
        _ => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "expected Offer, got Answer",
            ));
        }
    };

    let peer = open_peer(host, ice, RtcRole::Responder)?;
    let answer = peer.accept_offer(offer).await?;
    signal(
        send_signaling,
        WebRtcSignalingPayload::Answer {
            sdp: answer.sdp,
            ice_candidates: answer.ice_candidates,
        },
    )?;

    establish(peer.as_ref(), ice).await
}
