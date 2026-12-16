//! [`Sealable`]: a crafted packet whose AEAD seal, and so its anti-replay number, is applied as it
//! is queued.
//!
//! Each packet sealed under a key carries the next number of that key's anti-replay counter, and
//! the receiver refuses a number more than `HISTORY_LEN` below the highest it has accepted. Many
//! tasks seal under one key (the user's sends, the reader's acknowledgements, rekeys,
//! keep-alives), so when a packet was sealed in one place and queued in another, a sender held in
//! between (preempted under load) could see more than a window of later packets reach the wire
//! first. Its packet was then refused, and the receiver's ordered channel waited for it forever.
//!
//! So a crafter returns its packet unsealed, and [`OutboundPrimaryStreamSender::send_sealable`]
//! seals it and queues it in one critical section of the stream: the order numbers are drawn in
//! is the order packets are written. A packet that never goes to an ordered stream (a datagram)
//! is sealed where it is sent, with [`Sealable::seal`]. A packet sealed under no key is
//! [`Sealable::ready`].
//!
//! [`OutboundPrimaryStreamSender::send_sealable`]: crate::proto::outbound_primary::OutboundPrimaryStreamSender::send_sealable

use crate::constants::HDP_HEADER_BYTE_LEN;
use crate::error::NetworkError;
use bytes::BytesMut;
use citadel_crypt::ratchets::Ratchet;
use citadel_types::crypto::SecurityLevel;

/// A packet ready to queue: either sealed already, or with what seals it.
pub struct Sealable(Inner);

enum Inner {
    Sealed(BytesMut),
    Unsealed {
        packet: BytesMut,
        level: SecurityLevel,
        key: Box<dyn SealKey>,
    },
}

/// The ratchet a packet is sealed under, whatever its type.
trait SealKey: Send + Sync {
    fn seal(&self, level: SecurityLevel, packet: &mut BytesMut) -> Result<(), NetworkError>;
}

impl<R: Ratchet> SealKey for R {
    fn seal(&self, level: SecurityLevel, packet: &mut BytesMut) -> Result<(), NetworkError> {
        self.protect_message_packet(Some(level), HDP_HEADER_BYTE_LEN, packet)
    }
}

impl Sealable {
    /// `packet` (its HDP header, then its payload), to be sealed under `ratchet` at `level`.
    pub(crate) fn new<R: Ratchet>(ratchet: &R, level: SecurityLevel, packet: BytesMut) -> Self {
        Self(Inner::Unsealed {
            packet,
            level,
            key: Box::new(ratchet.clone()),
        })
    }

    /// A packet that needs no seal here: one sent before any key exists (a register stage, or a
    /// refusal), so it draws no anti-replay number.
    pub(crate) fn ready(packet: BytesMut) -> Self {
        Self(Inner::Sealed(packet))
    }

    /// The packet's length before its seal.
    pub(crate) fn len(&self) -> usize {
        match &self.0 {
            Inner::Sealed(packet) | Inner::Unsealed { packet, .. } => packet.len(),
        }
    }

    /// Whether sealing draws an anti-replay number, and so must happen where the packet is queued.
    pub(crate) fn draws_a_number(&self) -> bool {
        matches!(self.0, Inner::Unsealed { .. })
    }

    /// The packet, sealed now. For a packet queued on an ordered stream use
    /// `OutboundPrimaryStreamSender::send_sealable` instead, which seals it where it is queued.
    pub(crate) fn seal(self) -> Result<BytesMut, NetworkError> {
        match self.0 {
            Inner::Sealed(packet) => Ok(packet),
            Inner::Unsealed {
                mut packet,
                level,
                key,
            } => {
                key.seal(level, &mut packet)?;
                Ok(packet)
            }
        }
    }
}
