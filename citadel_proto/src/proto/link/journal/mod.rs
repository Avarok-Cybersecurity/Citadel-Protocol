//! The C2S journal (`docs/c2s-journal.md`): what one end of a managed C2S link sent and the other
//! end has not yet counted, kept to be sent again over the path a reattach brings.
//!
//! Both ends count the frames of the session's primary stream, across every stream it runs on:
//! the sender each frame its writer takes ([`LinkJournal::record`]), the receiver each frame its
//! reader passes on ([`Inbound::count`]). Frame `n` is the `n`-th of the session, so the counts
//! are the sequence numbers and nothing extra crosses the wire for them. The receiver tells its
//! count back every `ack_every` frames ([`ack`]), which trims the journal; a reattach carries each
//! end's count, and each end sends again, in order and as first sealed, every frame after the
//! count the other end reported ([`LinkJournal::tail_after`]).

pub(crate) mod ack;
mod inbound;
mod ledger;
pub(crate) mod resume;
mod stream;

use bytes::{Bytes, BytesMut};
use citadel_link::JournalPolicy;
use std::collections::VecDeque;

use crate::proto::outbound_sender::OutboundPacket;

pub(crate) use inbound::{Counted, Inbound};
pub(crate) use ledger::LinkLedger;
pub(crate) use stream::{StreamJournal, WriterJournal};

/// A frame as the writer took it, before the stream's header obfuscation.
#[derive(Clone, Debug)]
enum Frame {
    Contiguous(BytesMut),
    Split { header: BytesMut, payload: Bytes },
}

impl Frame {
    fn of(packet: &OutboundPacket) -> Option<Self> {
        match packet {
            OutboundPacket::Contiguous(buf) => Some(Frame::Contiguous(buf.clone())),
            OutboundPacket::Split { header, payload } => Some(Frame::Split {
                header: header.clone(),
                payload: payload.clone(),
            }),
            OutboundPacket::Flush(_) => None,
        }
    }

    fn len(&self) -> usize {
        match self {
            Frame::Contiguous(buf) => buf.len(),
            Frame::Split { header, payload } => header.len() + payload.len(),
        }
    }

    fn packet(&self) -> OutboundPacket {
        match self.clone() {
            Frame::Contiguous(buf) => OutboundPacket::Contiguous(buf),
            Frame::Split { header, payload } => OutboundPacket::Split { header, payload },
        }
    }
}

/// Why the frames after a count cannot be sent again.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum TailError {
    /// The journal outgrew its bounds and no longer holds the first frame the other end lacks.
    Overflowed,
    /// The other end claims frames this end never sent.
    Ahead,
}

/// What one end sent: the count, and the frames the other end has not acknowledged, within the
/// policy's bounds.
#[derive(Debug)]
pub(crate) struct LinkJournal {
    policy: JournalPolicy,
    /// Frames sent on the session so far: the last frame's sequence number.
    sent: u64,
    /// Frames `sent - frames.len() + 1 ..= sent`, oldest first.
    frames: VecDeque<Frame>,
    bytes: usize,
}

impl LinkJournal {
    pub(crate) fn new(policy: JournalPolicy) -> Self {
        Self {
            policy,
            sent: 0,
            frames: VecDeque::new(),
            bytes: 0,
        }
    }

    #[cfg(test)]
    pub(crate) fn sent(&self) -> u64 {
        self.sent
    }

    /// Counts a frame the writer took and keeps it. A flush barrier is no frame. Past its bounds
    /// the journal lets its oldest frames go; a reattach that needs one is refused.
    pub(crate) fn record(&mut self, packet: &OutboundPacket) {
        let Some(frame) = Frame::of(packet) else {
            return;
        };
        self.sent += 1;
        self.bytes += frame.len();
        self.frames.push_back(frame);
        while self.frames.len() > self.policy.max_frames || self.bytes > self.policy.max_bytes {
            self.drop_oldest();
        }
    }

    /// The other end has counted the first `received` frames: they need not be kept.
    pub(crate) fn ack(&mut self, received: u64) {
        let received = received.min(self.sent);
        while self.first_kept().is_some_and(|first| first <= received) {
            self.drop_oldest();
        }
    }

    /// Every frame after the first `received`, in order, to be sent again as they were.
    pub(crate) fn tail_after(&self, received: u64) -> Result<Vec<OutboundPacket>, TailError> {
        if received > self.sent {
            return Err(TailError::Ahead);
        }
        let missing = (self.sent - received) as usize;
        if missing > self.frames.len() {
            return Err(TailError::Overflowed);
        }
        let skip = self.frames.len() - missing;
        Ok(self.frames.iter().skip(skip).map(Frame::packet).collect())
    }

    /// The counts the frames after which can all be sent again: from the floor to `sent`.
    pub(crate) fn resendable(&self) -> (u64, u64) {
        (self.sent - self.frames.len() as u64, self.sent)
    }

    /// The sequence number of the oldest frame kept.
    fn first_kept(&self) -> Option<u64> {
        (!self.frames.is_empty()).then(|| self.sent - self.frames.len() as u64 + 1)
    }

    fn drop_oldest(&mut self) {
        if let Some(frame) = self.frames.pop_front() {
            self.bytes -= frame.len();
        }
    }

    #[cfg(test)]
    pub(crate) fn kept(&self) -> (usize, usize) {
        (self.frames.len(), self.bytes)
    }
}

#[cfg(test)]
mod tests;
