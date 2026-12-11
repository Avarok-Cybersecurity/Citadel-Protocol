//! [`RtcPeer`], a peer connection whose descriptions are still being exchanged, and [`RtcLink`],
//! one that is connecting or connected.

use std::collections::HashSet;
use std::io;
use std::time::Instant;

use citadel_io::tokio::sync::watch;
use str0m::change::SdpPendingOffer;
use str0m::Candidate;

use super::super::webrtc_types::{Fingerprints, RtcChannelKind, RtcRoute};
use super::channel::{channel_pair, OpeningChannel, RtcChannel};
use super::connection::Connection;
use super::driver::Driver;
use super::gather::{gather, RtcReach};
use super::paths::Paths;

/// What a peer connection is opened with.
#[derive(Clone)]
pub struct RtcPeerSpec {
    /// Whether the channel for datagrams is opened beside the reliable one. Both peers must
    /// agree: it is pre-negotiated, so neither announces it.
    pub unreliable: bool,
    pub reach: RtcReach,
}

/// A peer connection that has gathered its addresses and not met its peer.
pub struct RtcPeer {
    connection: Connection,
    paths: Paths,
    unreliable: bool,
    offered: Option<(String, SdpPendingOffer)>,
}

/// A peer connection that knows its peer. Its channels open once ICE and DTLS are through; the
/// connection lives as long as they do.
pub struct RtcLink {
    reliable: Option<OpeningChannel>,
    unreliable: Option<OpeningChannel>,
    route: watch::Receiver<Option<RtcRoute>>,
    fingerprints: Fingerprints,
}

/// The candidates a description's peer listed, in its SDP lines and beside it. What cannot be
/// parsed is a form this node does not speak (a `.local` name, TCP) and is left out.
fn remote_candidates(sdp: &str, beside: &[String]) -> Vec<Candidate> {
    let lines = sdp.lines().filter_map(|line| line.strip_prefix("a="));
    lines
        .chain(beside.iter().map(String::as_str))
        .filter(|line| line.starts_with("candidate:"))
        .filter_map(|line| Candidate::from_sdp_string(line).ok())
        .collect()
}

impl RtcPeer {
    pub async fn open(spec: RtcPeerSpec) -> io::Result<Self> {
        let (paths, candidates) = gather(spec.reach).await?;
        Ok(Self {
            connection: Connection::new(candidates, Instant::now()),
            paths,
            unreliable: spec.unreliable,
            offered: None,
        })
    }

    /// Initiator: the offer, its candidates within. Asked again, it is the same one.
    pub fn create_offer(&mut self) -> io::Result<String> {
        if let Some((sdp, _)) = &self.offered {
            return Ok(sdp.clone());
        }
        let (sdp, pending) = self.connection.offer(self.unreliable)?;
        self.offered = Some((sdp.clone(), pending));
        Ok(sdp)
    }

    /// Initiator: meets the peer whose answer this is. `candidates` are those sent beside it.
    pub fn apply_answer(mut self, sdp: &str, candidates: &[String]) -> io::Result<RtcLink> {
        let (offer, pending) = self
            .offered
            .take()
            .ok_or_else(|| io::Error::other("an answer to no offer"))?;
        self.connection.accept_answer(pending, sdp)?;
        self.meet(Fingerprints::of(&offer, sdp)?, sdp, candidates)
    }

    /// Responder: the answer to `sdp`, its candidates within, and the link it starts.
    pub fn accept_offer(
        mut self,
        sdp: &str,
        candidates: &[String],
    ) -> io::Result<(String, RtcLink)> {
        let answer = self.connection.accept_offer(sdp, self.unreliable)?;
        let fingerprints = Fingerprints::of(&answer, sdp)?;
        Ok((answer, self.meet(fingerprints, sdp, candidates)?))
    }

    fn meet(
        mut self,
        fingerprints: Fingerprints,
        sdp: &str,
        beside: &[String],
    ) -> io::Result<RtcLink> {
        let remote = remote_candidates(sdp, beside);
        let ips: HashSet<_> = remote.iter().map(|c| c.addr().ip()).collect();
        self.paths.permit(ips);
        self.connection.add_remote(&remote);
        log::info!(target: "citadel", "[WebRTC] the peer listed {} address(es)", remote.len());

        let (reliable_port, reliable) = channel_pair(RtcChannelKind::Reliable);
        let (unreliable_port, unreliable) = match self.unreliable {
            true => {
                let (port, opening) = channel_pair(RtcChannelKind::Unreliable);
                (Some(port), Some(opening))
            }
            false => (None, None),
        };
        let (route_tx, route) = watch::channel(None);
        citadel_io::tokio::spawn(
            Driver {
                connection: self.connection,
                paths: self.paths,
                reliable: reliable_port,
                unreliable: unreliable_port,
                route: route_tx,
                relayed_to: None,
            }
            .run(),
        );
        Ok(RtcLink {
            reliable: Some(reliable),
            unreliable,
            route,
            fingerprints,
        })
    }
}

impl RtcLink {
    /// The channel of `kind`, once it is open. Each can be taken once.
    pub async fn open_channel(&mut self, kind: RtcChannelKind) -> io::Result<RtcChannel> {
        let opening = match kind {
            RtcChannelKind::Reliable => self.reliable.take(),
            RtcChannelKind::Unreliable => self.unreliable.take(),
        };
        opening
            .ok_or_else(|| io::Error::other(format!("the {kind:?} channel is not to be had")))?
            .open()
            .await
    }

    /// The route in use; none before a channel opened.
    pub fn route(&self) -> Option<RtcRoute> {
        *self.route.borrow()
    }

    /// The certificates each end's DTLS is bound to. An exchange of descriptions the peers did
    /// not authenticate proves nothing until each has confirmed these to the other.
    pub fn fingerprints(&self) -> &Fingerprints {
        &self.fingerprints
    }
}
