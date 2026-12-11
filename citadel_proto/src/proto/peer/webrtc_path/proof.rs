//! What a probe over a WebRTC path proves beside that the path carries traffic: that its DTLS
//! ends at the peer.
//!
//! The server relays the two descriptions, so it could name its own certificate in each and sit
//! between the ends. A probe is sealed under the peers' session, which the server is not part of;
//! each carries the certificates its sender sees, and is refused unless they are the ones its
//! receiver sees. A refused probe is not answered, so the route is never promoted.
//!
//! A browser from before this (protocol 0.12.11) sends the nonce alone and understands nothing
//! else. The server also relays the versions, so it could name an old one for each end to have
//! both skip the check; the nonces this end sends to such a peer are therefore marked, and a
//! marked probe from a peer that "predates" the check proves the version was changed on the way.

use citadel_wire::udp_traversal::webrtc_types::Fingerprints;

/// The high half of every nonce sent to a peer taken for an old one. An old peer's own nonces are
/// random: one in 2^32 routes would start in this range, be refused, and stay on the relay.
const CAN_PROVE_CERTIFICATES: u32 = 0x4345_5254;

const NONCE: usize = size_of::<u64>();
const CERTIFICATE: usize = 32;

/// What the peer can prove.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PeerProof {
    /// It names the certificates in every probe, and must.
    Certificates,
    /// It is too old to (a browser on protocol 0.12.11 or before).
    PredatesCertificates,
}

/// Why a probe or an answer proves nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// Not a probe's payload.
    Malformed,
    /// It names no certificates, and this peer must.
    CertificatesMissing,
    /// The peer sees other certificates than this end: something is between them.
    CertificatesDiffer,
    /// The peer can name certificates, although the key exchange said it cannot.
    VersionChanged,
}

/// The proof one route's probes carry and are held to.
#[derive(Clone, Copy, Debug)]
pub(crate) struct RouteProof {
    pub(crate) peer: PeerProof,
    pub(crate) certificates: Fingerprints,
}

impl RouteProof {
    /// The first nonce of the route's probes, from `random`.
    pub(crate) fn first_nonce(&self, random: u64) -> u64 {
        match self.peer {
            PeerProof::Certificates => random,
            PeerProof::PredatesCertificates => {
                u64::from(CAN_PROVE_CERTIFICATES) << 32 | random >> 33
            }
        }
    }

    /// The payload of a probe or an answer carrying `nonce`.
    pub(crate) fn payload(&self, nonce: u64) -> Vec<u8> {
        let mut payload = nonce.to_be_bytes().to_vec();
        if self.peer == PeerProof::Certificates {
            payload.extend(self.certificates.local);
            payload.extend(self.certificates.remote);
        }
        payload
    }

    /// The nonce of the peer's probe.
    pub(crate) fn probe(&self, payload: &[u8]) -> Result<u64, Refused> {
        let nonce = self.answer(payload)?;
        let marked = (nonce >> 32) as u32 == CAN_PROVE_CERTIFICATES;
        if marked && payload.len() == NONCE {
            return Err(Refused::VersionChanged);
        }
        Ok(nonce)
    }

    /// The nonce of the peer's answer, one of this end's own.
    pub(crate) fn answer(&self, payload: &[u8]) -> Result<u64, Refused> {
        let (nonce, named) = payload
            .split_first_chunk::<NONCE>()
            .ok_or(Refused::Malformed)?;
        match (named.len(), self.peer) {
            (0, PeerProof::PredatesCertificates) => {}
            (0, PeerProof::Certificates) => return Err(Refused::CertificatesMissing),
            (len, _) if len == 2 * CERTIFICATE => {
                let (theirs, ours) = named.split_at(CERTIFICATE);
                if theirs != self.certificates.remote || ours != self.certificates.local {
                    return Err(Refused::CertificatesDiffer);
                }
            }
            _ => return Err(Refused::Malformed),
        }
        Ok(u64::from_be_bytes(*nonce))
    }
}

#[cfg(test)]
#[path = "proof_tests.rs"]
mod tests;
