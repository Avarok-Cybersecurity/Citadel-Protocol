//! DTLS that arrives before ICE has found the peer at its source.
//!
//! The end that starts DTLS sends as soon as its own checks succeed, which is about when its last
//! check arrives here, and half a round trip before this end's own check is answered. Refused, that
//! first message would be repeated a second later, so every connection would open a second late.

use super::paths::Arrived;

/// A first flight is one datagram, or two with a large key share; each may come twice.
const MOST: usize = 4;

/// Holds the first few. Anyone can reach an open port, so there is no room for more: what a
/// stranger displaces is repeated by the peer, as it would be had it been lost.
#[derive(Default)]
pub(super) struct EarlyDtls(Vec<Arrived>);

/// DTLS records start with 20 to 63 (RFC 7983 section 7).
pub(super) fn is_dtls(datagram: &[u8]) -> bool {
    matches!(datagram.first(), Some(20..=63))
}

impl EarlyDtls {
    pub(super) fn hold(&mut self, datagram: Arrived) {
        if is_dtls(&datagram.bytes) && self.0.len() < MOST {
            self.0.push(datagram);
        }
    }

    /// The first one whose source `is_found` now says is the peer's.
    pub(super) fn take(&mut self, is_found: impl Fn(&Arrived) -> bool) -> Option<Arrived> {
        let found = self.0.iter().position(is_found)?;
        Some(self.0.remove(found))
    }

    pub(super) fn forget(&mut self) {
        self.0.clear();
    }
}
