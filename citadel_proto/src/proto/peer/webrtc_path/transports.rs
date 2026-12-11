//! What a pair opens its direct path on. Each end says what it can, over the pair's own sealed
//! coordination stream, so the server that relays the exchange cannot change the answer.

use citadel_io::time::timeout;
use citadel_types::proto::timing::P2P_STAGE_TIMEOUT;
use netbeam::sync::network_endpoint::NetworkEndpoint;
use serde::{Deserialize, Serialize};

use super::proof::PeerProof;
use crate::constants::{protocol_version_at_least, DIRECT_TRANSPORTS_SINCE};
use crate::proto::peer::coordination::DIRECT_TRANSPORTS;

/// The transports a node can open a direct path on. Bits this version does not know are ignored.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectTransports(u8);

const QUIC_BIT: u8 = 1;
const WEBRTC_BIT: u8 = 1 << 1;

impl DirectTransports {
    /// QUIC over a punched or relayed UDP socket: two native nodes.
    pub const QUIC: Self = Self(QUIC_BIT);
    /// WebRTC data channels: all a browser has.
    pub const WEBRTC: Self = Self(WEBRTC_BIT);
    /// Both, QUIC preferred.
    pub const ALL: Self = Self(QUIC_BIT | WEBRTC_BIT);
    /// What this platform can open.
    #[cfg(not(target_family = "wasm"))]
    pub const PLATFORM: Self = Self::ALL;
    /// What this platform can open.
    #[cfg(target_family = "wasm")]
    pub const PLATFORM: Self = Self::WEBRTC;

    /// Those in both.
    pub fn and(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    pub(crate) fn has(self, other: Self) -> bool {
        self.and(other) == other
    }
}

/// What a pair opens its direct path on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PathTransport {
    Quic,
    WebRtc {
        proof: PeerProof,
        /// Files keep to the server relay. A browser and a native node send them there; on the
        /// channel their calls share, a large one would hold up the sound.
        files_on_relay: bool,
    },
    /// The ends have none in common: the pair stays on the server relay.
    Nothing,
}

/// The pair's transport, the same on both ends. A `peer` that predates the exchange says nothing
/// and is taken for this end's own kind: what the pair did before there was a choice.
pub(crate) fn choose(local: DirectTransports, peer: Option<DirectTransports>) -> PathTransport {
    let (shared, proof) = match peer {
        Some(peer) => (local.and(peer), PeerProof::Certificates),
        None => (local, PeerProof::PredatesCertificates),
    };
    if shared.has(DirectTransports::QUIC) {
        PathTransport::Quic
    } else if shared.has(DirectTransports::WEBRTC) {
        PathTransport::WebRtc {
            proof,
            files_on_relay: peer.is_some_and(|peer| peer != local),
        }
    } else {
        PathTransport::Nothing
    }
}

/// Whether a peer of this version takes part in the choice.
pub(crate) fn can_choose(peer_protocol_version: Option<u32>) -> bool {
    protocol_version_at_least(peer_protocol_version, DIRECT_TRANSPORTS_SINCE)
}

/// Agrees the pair's transport, once per pair. `None` when the coordination stream failed or the
/// peer did not answer.
pub(crate) async fn agree(
    app: &NetworkEndpoint,
    local: DirectTransports,
    peer_protocol_version: Option<u32>,
) -> Option<PathTransport> {
    if !can_choose(peer_protocol_version) {
        return Some(choose(local, None));
    }
    let topic = app.on(DIRECT_TRANSPORTS);
    match timeout(P2P_STAGE_TIMEOUT, topic.sync_exchange_payload(local)).await {
        Ok(Ok(peer)) => Some(choose(local, Some(peer))),
        Ok(Err(err)) => {
            log::warn!(target: "citadel", "The peers could not agree on a direct transport: {err}");
            None
        }
        Err(_) => {
            log::warn!(target: "citadel", "The peer named no direct transport within {P2P_STAGE_TIMEOUT:?}");
            None
        }
    }
}

#[cfg(test)]
#[path = "transports_tests.rs"]
mod tests;
