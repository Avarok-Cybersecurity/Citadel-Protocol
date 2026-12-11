//! What both ends of a WebRTC peer connection agree on, whether a browser holds it or a native
//! node does (`webrtc`).

use std::io;

/// Which end of the exchange a peer connection is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RtcRole {
    /// Creates the reliable channel and the offer.
    Initiator,
    /// Answers the offer and accepts the initiator's reliable channel.
    Responder,
}

/// The two channels a peer connection carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RtcChannelKind {
    /// Ordered and reliable: the P2P primary stream.
    Reliable,
    /// Unordered, no retransmits: the UDP subsystem's datagrams.
    Unreliable,
}

/// Where a connected peer connection's traffic goes, from its selected candidate pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RtcRoute {
    /// Between the peers' own addresses.
    Direct,
    /// Through a TURN relay; `both` when each peer sends through one of its own.
    Relayed { both: bool },
}

/// Label of the ordered, reliable channel, which the initiator announces in-band.
pub const RELIABLE_DATACHANNEL_LABEL: &str = "citadel";
/// Label of the pre-negotiated unordered channel that backs the UDP subsystem.
pub const UDP_DATACHANNEL_LABEL: &str = "citadel-udp";
/// Pre-negotiated SCTP stream id of the UDP channel. Auto-assigned ids start at 0/1 (the reliable
/// channel), so a fixed high id never collides with them.
pub const UDP_DATACHANNEL_ID: u16 = 101;

/// The certificates the two ends' DTLS is bound to, as `sha-256 AB:CD:…`.
///
/// Each end of a connection checks the other's certificate against the description it was given,
/// so the two ends are who they think only once they have confirmed these to each other.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fingerprints {
    pub local: String,
    pub remote: String,
}

impl Fingerprints {
    /// The fingerprints named by this end's description and the peer's.
    pub fn of(local_sdp: &str, remote_sdp: &str) -> io::Result<Self> {
        Ok(Self {
            local: fingerprint(local_sdp)?,
            remote: fingerprint(remote_sdp)?,
        })
    }
}

/// The one certificate `sdp` names. A description that names several is refused: which of them
/// the DTLS below would accept is not this code's to guess.
fn fingerprint(sdp: &str) -> io::Result<String> {
    let mut named = sdp
        .lines()
        .filter_map(|line| line.trim_end().strip_prefix("a=fingerprint:"));
    let refused = |why| io::Error::new(io::ErrorKind::InvalidData, why);
    let first = named
        .next()
        .ok_or_else(|| refused("the WebRTC description names no certificate"))?;
    if named.any(|other| !other.eq_ignore_ascii_case(first)) {
        return Err(refused("the WebRTC description names several certificates"));
    }
    match first.split_once(' ') {
        Some((hash, digest)) if hash.eq_ignore_ascii_case("sha-256") => {
            Ok(format!("sha-256 {}", digest.trim().to_ascii_uppercase()))
        }
        _ => Err(refused("the WebRTC certificate is not named by SHA-256")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn named(fingerprints: &[&str]) -> String {
        let lines = fingerprints
            .iter()
            .map(|f| format!("a=fingerprint:{f}\r\n"));
        format!("v=0\r\n{}m=application 9\r\n", lines.collect::<String>())
    }

    #[test]
    fn a_certificate_is_the_same_however_its_digest_is_written() {
        let pair = Fingerprints::of(&named(&["sha-256 ab:0C"]), &named(&["SHA-256 AB:0c"]));
        let pair = pair.unwrap();
        assert_eq!(pair.local, "sha-256 AB:0C");
        assert_eq!(pair.local, pair.remote);
    }

    #[test]
    fn a_description_must_name_exactly_one_certificate_by_sha_256() {
        let good = named(&["sha-256 AB", "sha-256 AB"]);
        for bad in [
            named(&[]),
            named(&["sha-256 AB", "sha-256 CD"]),
            named(&["sha-1 AB"]),
        ] {
            assert!(Fingerprints::of(&good, &bad).is_err(), "{bad}");
            assert!(Fingerprints::of(&bad, &good).is_err(), "{bad}");
        }
        assert!(Fingerprints::of(&good, &good).is_ok());
    }
}
