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

/// The SHA-256 digests of the certificates the two ends' DTLS is bound to.
///
/// Each end of a connection checks the other's certificate against the description it was given,
/// so the two ends are who they think only once they have confirmed these to each other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fingerprints {
    pub local: [u8; 32],
    pub remote: [u8; 32],
}

impl Fingerprints {
    /// The certificates named by this end's description and the peer's.
    pub fn of(local_sdp: &str, remote_sdp: &str) -> io::Result<Self> {
        Ok(Self {
            local: certificate(local_sdp)?,
            remote: certificate(remote_sdp)?,
        })
    }
}

/// The one certificate `sdp` names. A description that names several is refused: which of them
/// the DTLS below would accept is not this code's to guess.
fn certificate(sdp: &str) -> io::Result<[u8; 32]> {
    let mut named = sdp
        .lines()
        .filter_map(|line| line.trim_end().strip_prefix("a=fingerprint:"))
        .map(sha256_digest);
    let refused = |why| io::Error::new(io::ErrorKind::InvalidData, why);
    let first = named
        .next()
        .ok_or_else(|| refused("the WebRTC description names no certificate"))?
        .ok_or_else(|| refused("the WebRTC certificate is not named by a SHA-256 digest"))?;
    if named.any(|other| other != Some(first)) {
        return Err(refused("the WebRTC description names several certificates"));
    }
    Ok(first)
}

/// The digest of `sha-256 AB:CD:…`.
fn sha256_digest(fingerprint: &str) -> Option<[u8; 32]> {
    let (hash, digest) = fingerprint.split_once(' ')?;
    if !hash.eq_ignore_ascii_case("sha-256") {
        return None;
    }
    let bytes = digest.trim().split(':').map(|byte| {
        let is_byte = byte.len() == 2 && byte.bytes().all(|digit| digit.is_ascii_hexdigit());
        is_byte.then(|| u8::from_str_radix(byte, 16).ok())?
    });
    bytes.collect::<Option<Vec<u8>>>()?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(byte: &str) -> String {
        [byte; 32].join(":")
    }

    fn named(fingerprints: &[String]) -> String {
        let lines = fingerprints
            .iter()
            .map(|f| format!("a=fingerprint:{f}\r\n"));
        format!("v=0\r\n{}m=application 9\r\n", lines.collect::<String>())
    }

    #[test]
    fn a_certificate_is_the_same_however_its_digest_is_written() {
        let lower = named(&[format!("sha-256 {}", digest("ab"))]);
        let upper = named(&[format!("SHA-256 {}", digest("AB"))]);
        let pair = Fingerprints::of(&lower, &upper).unwrap();
        assert_eq!((pair.local, pair.remote), ([0xab; 32], [0xab; 32]));
    }

    #[test]
    fn a_description_must_name_exactly_one_certificate_by_sha_256() {
        let ab = format!("sha-256 {}", digest("AB"));
        let good = named(&[ab.clone(), ab.clone()]);
        for bad in [
            named(&[]),
            named(&[ab.clone(), format!("sha-256 {}", digest("CD"))]),
            named(&[ab.clone(), format!("sha-1 {}", digest("AB"))]),
            named(&[format!("sha-1 {}", digest("AB"))]),
            named(&["sha-256 AB:CD".into()]),
            named(&[format!("sha-256 {}", digest("+B"))]),
        ] {
            assert!(Fingerprints::of(&good, &bad).is_err(), "{bad}");
            assert!(Fingerprints::of(&bad, &good).is_err(), "{bad}");
        }
        assert!(Fingerprints::of(&good, &good).is_ok());
    }
}
