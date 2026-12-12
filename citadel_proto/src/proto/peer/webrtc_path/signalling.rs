//! The offer and the answer, exchanged through the server, and the channels they yield.

use std::future::Future;
use std::io;
use std::time::Duration;

use citadel_crypt::ratchets::Ratchet;
use citadel_io::time::timeout;
use citadel_io::tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};
use citadel_types::crypto::SecurityLevel;
use citadel_wire::udp_traversal::webrtc_types::{Fingerprints, RtcRole, RtcRoute};

use super::end::{EndSpec, OpenedPath, SessionDescription, WebRtcEnd};
use crate::error::NetworkError;
use crate::proto::endpoint_crypto_accessor::EndpointCryptoAccessor;
use crate::proto::misc::platform_ops::PlatformOps;
use crate::proto::packet_crafter::peer_cmd::craft_peer_signal;
use crate::proto::peer::p2p_path::P2pRoute;
use crate::proto::peer::peer_crypt::WebRtcSignalingPayload;
use crate::proto::peer::peer_layer::{PeerConnectionType, PeerSignal};
use crate::proto::remote::Ticket;
use crate::proto::session::CitadelSession;

/// How long the channel for datagrams may take to open after the reliable one did.
const DATAGRAM_CHANNEL_TIMEOUT: Duration = Duration::from_secs(5);

/// The signalling with one peer: registered while it lives, so the peer's descriptions reach it.
pub(super) struct Signalling<R: Ratchet, T: PlatformOps> {
    session: CitadelSession<R, T>,
    peer_connection_type: PeerConnectionType,
    ticket: Ticket,
    peer_cid: u64,
    inbox: UnboundedSender<WebRtcSignalingPayload>,
    received: UnboundedReceiver<WebRtcSignalingPayload>,
    heard: bool,
}

impl<R: Ratchet, T: PlatformOps> Signalling<R, T> {
    pub(super) fn open(
        session: CitadelSession<R, T>,
        peer_connection_type: PeerConnectionType,
        ticket: Ticket,
        peer_cid: u64,
    ) -> Self {
        let (inbox, received) = unbounded_channel();
        let _ = inner_mut_state!(session.state_container)
            .webrtc_signaling_channels
            .insert(peer_cid, inbox.clone());
        Self {
            session,
            peer_connection_type,
            ticket,
            peer_cid,
            inbox,
            received,
            heard: false,
        }
    }

    /// Whether the peer has sent a description.
    pub(super) fn heard(&self) -> bool {
        self.heard
    }

    fn send(&self, payload: WebRtcSignalingPayload) -> Result<(), NetworkError> {
        let signal = PeerSignal::WebRtcSignaling {
            peer_conn_type: self.peer_connection_type,
            payload,
        };
        let timestamp = self.session.time_tracker.get_global_time_ns();
        let packet = EndpointCryptoAccessor::C2S(self.session.state_container.clone())
            .borrow_hr(None, |ratchet, _| {
                craft_peer_signal(
                    ratchet,
                    signal,
                    self.ticket,
                    timestamp,
                    SecurityLevel::Standard,
                )
            })
            .map_err(|err| NetworkError::generic(err.into_string()))??;
        self.session
            .send_to_primary_stream(Some(self.ticket), packet)
    }

    async fn next(&mut self) -> io::Result<WebRtcSignalingPayload> {
        let payload = self.received.recv().await;
        self.heard |= payload.is_some();
        payload.ok_or_else(|| io::Error::other("the signalling ended"))
    }

    /// Opens an end, exchanges the descriptions, and waits for the channels.
    pub(super) async fn meet<E: WebRtcEnd, F>(
        &mut self,
        spec: EndSpec,
        relay_only: bool,
        open: F,
    ) -> io::Result<OpenedPath<E::Stream>>
    where
        F: Future<Output = io::Result<E>>,
    {
        let sent = |err: NetworkError| io::Error::other(err.into_string());
        let (mut end, certificates) = match spec.role {
            RtcRole::Initiator => {
                let mut end = open.await?;
                let SessionDescription {
                    sdp,
                    ice_candidates,
                } = end.create_offer().await?;
                let offered = sdp.clone();
                self.send(WebRtcSignalingPayload::Offer {
                    sdp,
                    ice_candidates,
                })
                .map_err(sent)?;
                let WebRtcSignalingPayload::Answer {
                    sdp,
                    ice_candidates,
                } = self.next().await?
                else {
                    return Err(out_of_turn("an offer instead of an answer"));
                };
                let certificates = Fingerprints::of(&offered, &sdp)?;
                end.apply_answer(SessionDescription {
                    sdp,
                    ice_candidates,
                })
                .await?;
                (end, certificates)
            }
            RtcRole::Responder => {
                // This end finds its own addresses while the other finds its, not after.
                let (offer, mut end) = futures::future::try_join(self.next(), open).await?;
                let WebRtcSignalingPayload::Offer {
                    sdp,
                    ice_candidates,
                } = offer
                else {
                    return Err(out_of_turn("an answer to no offer"));
                };
                let offered = sdp.clone();
                let SessionDescription {
                    sdp,
                    ice_candidates,
                } = end
                    .accept_offer(SessionDescription {
                        sdp,
                        ice_candidates,
                    })
                    .await?;
                let certificates = Fingerprints::of(&sdp, &offered)?;
                self.send(WebRtcSignalingPayload::Answer {
                    sdp,
                    ice_candidates,
                })
                .map_err(sent)?;
                (end, certificates)
            }
        };
        let stream = end.open_stream().await?;
        let datagrams = match spec.unreliable {
            true => open_datagrams(&mut end).await,
            false => None,
        };
        Ok(OpenedPath {
            stream,
            datagrams,
            route: route(&mut end, relay_only).await?,
            certificates,
        })
    }
}

impl<R: Ratchet, T: PlatformOps> Drop for Signalling<R, T> {
    fn drop(&mut self) {
        let mut state = inner_mut_state!(self.session.state_container);
        let is_ours = state
            .webrtc_signaling_channels
            .get(&self.peer_cid)
            .is_some_and(|current| current.same_channel(&self.inbox));
        if is_ours {
            let _ = state.webrtc_signaling_channels.remove(&self.peer_cid);
        }
    }
}

fn out_of_turn(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("the peer sent {what}"))
}

/// Without this channel the path still carries the connection; only its datagrams are missing.
async fn open_datagrams<E: WebRtcEnd>(
    end: &mut E,
) -> Option<crate::proto::misc::udp_internal_interface::UdpSplittableTypes> {
    match timeout(DATAGRAM_CHANNEL_TIMEOUT, end.open_datagrams()).await {
        Ok(Ok(channel)) => Some(channel),
        Ok(Err(err)) => {
            log::warn!(target: "citadel", "[WebRTC P2P] no channel for datagrams: {err}");
            None
        }
        Err(_) => {
            log::warn!(target: "citadel", "[WebRTC P2P] the channel for datagrams did not open within {DATAGRAM_CHANNEL_TIMEOUT:?}");
            None
        }
    }
}

/// The route under a connected end. A relay-only exchange that came out direct is refused: its
/// host did not honour the rule, and the path must not be used.
async fn route<E: WebRtcEnd>(end: &mut E, relay_only: bool) -> io::Result<P2pRoute> {
    match end.route().await {
        Ok(RtcRoute::Relayed { both }) => Ok(P2pRoute::Turn { relayed_both: both }),
        Ok(RtcRoute::Direct) if relay_only => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the connection is direct although only a relay was allowed",
        )),
        Ok(RtcRoute::Direct) => Ok(P2pRoute::Direct),
        Err(err) => {
            log::warn!(target: "citadel", "[WebRTC P2P] the route is unknown ({err}); reported as what the attempt allowed");
            Ok(match relay_only {
                true => P2pRoute::Turn {
                    relayed_both: false,
                },
                false => P2pRoute::Direct,
            })
        }
    }
}

#[cfg(test)]
#[path = "signalling_tests.rs"]
mod tests;
