//! Which of the candidate pairs carries the connection, and whether a relay is in it.

use std::collections::HashSet;
use std::net::SocketAddr;

use str0m::net::Transmit;
use str0m::{Candidate, CandidateKind};

use super::super::webrtc_types::RtcRoute;

#[derive(Default)]
pub(super) struct Route {
    /// This side's relayed address, when it allocated one.
    local_relay: Option<SocketAddr>,
    remote_relays: HashSet<SocketAddr>,
    chosen: Option<(SocketAddr, SocketAddr)>,
}

impl Route {
    pub(super) fn offered(&mut self, candidate: &Candidate) {
        if candidate.kind() == CandidateKind::Relayed {
            self.local_relay = Some(candidate.addr());
        }
    }

    pub(super) fn learned(&mut self, candidate: &Candidate) {
        if candidate.kind() == CandidateKind::Relayed {
            self.remote_relays.insert(candidate.addr());
        }
    }

    /// ICE checks every pair; DTLS goes over the chosen one alone (its records start with 20 to
    /// 63, RFC 7983 section 7).
    pub(super) fn sent(&mut self, transmit: &Transmit) {
        if matches!(transmit.contents.first(), Some(20..=63)) {
            self.chosen = Some((transmit.source, transmit.destination));
        }
    }

    /// The route in use, once DTLS has gone over it.
    pub(super) fn kind(&self) -> Option<RtcRoute> {
        let (source, destination) = self.chosen?;
        let ours = self.local_relay == Some(source);
        let theirs = self.remote_relays.contains(&destination);
        Some(match ours || theirs {
            false => RtcRoute::Direct,
            true => RtcRoute::Relayed {
                both: ours && theirs,
            },
        })
    }

    /// The peer this side's relay sends to, when the route starts there.
    pub(super) fn relayed_to(&self) -> Option<SocketAddr> {
        self.chosen
            .filter(|(source, _)| self.local_relay == Some(*source))
            .map(|(_, destination)| destination)
    }
}
