//! A managed session's journal and count, shared by the writer, the reader and the reattach.

use citadel_io::Mutex;
use citadel_link::JournalPolicy;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use super::{Counted, Inbound, LinkJournal, TailError};
use crate::proto::outbound_sender::OutboundPacket;

pub(crate) struct LinkLedger {
    policy: JournalPolicy,
    journal: Mutex<LinkJournal>,
    inbound: Mutex<Inbound>,
    /// Until the other end is known to be too old to journal (`off`), every frame is kept.
    on: AtomicBool,
    /// The other end's count, from the reattach: the next stream first sends what follows it.
    resend_after: Mutex<Option<u64>>,
    /// The session's abandoned rekey rounds when its current stream started (`rekey_settled`).
    abandoned_at_start: AtomicU64,
}

impl LinkLedger {
    pub(crate) fn new(policy: JournalPolicy) -> Self {
        Self {
            policy,
            journal: Mutex::new(LinkJournal::new(policy)),
            inbound: Mutex::new(Inbound::default()),
            on: AtomicBool::new(true),
            resend_after: Mutex::new(None),
            abandoned_at_start: AtomicU64::new(0),
        }
    }

    /// The other end does not journal: nothing is kept or acknowledged, and the session is never
    /// reattached (`swap::hold_for`).
    pub(crate) fn off(&self) {
        self.on.store(false, Ordering::SeqCst);
        *self.journal.lock() = LinkJournal::new(self.policy);
    }

    pub(crate) fn is_on(&self) -> bool {
        self.on.load(Ordering::SeqCst)
    }

    /// The writer took `packet`.
    pub(crate) fn record(&self, packet: &OutboundPacket) {
        if self.is_on() {
            self.journal.lock().record(packet);
        }
    }

    /// The other end acknowledged its first `received` frames.
    pub(crate) fn acked(&self, received: u64) {
        self.journal.lock().ack(received);
    }

    /// The generation a new stream's reader and writer run in.
    pub(crate) fn generation(&self) -> u64 {
        self.inbound.lock().generation()
    }

    /// Whether a reattach fenced `generation`: its writer must write nothing more.
    pub(crate) fn is_fenced(&self, generation: u64) -> bool {
        self.inbound.lock().generation() != generation
    }

    /// The reader passed on a frame read in `generation`; `None` when fenced.
    pub(crate) fn count(&self, generation: u64) -> Option<Counted> {
        let counted = self
            .inbound
            .lock()
            .count(generation, self.policy.ack_every)?;
        Some(if self.is_on() {
            counted
        } else {
            Counted { ack: None }
        })
    }

    /// Fences the current stream and returns the final count of frames received.
    pub(crate) fn fence(&self) -> u64 {
        self.inbound.lock().fence()
    }

    /// Whether the frames after the other end's `received` can all be sent again.
    pub(crate) fn can_resend_after(&self, received: u64) -> Result<(), TailError> {
        self.journal.lock().tail_after(received).map(|_| ())
    }

    /// The other end's counts this end can send again after ([`LinkJournal::resendable`]).
    pub(crate) fn resendable(&self) -> (u64, u64) {
        self.journal.lock().resendable()
    }

    /// The next stream starts by sending again every frame after the other end's `received`.
    pub(crate) fn resend_after(&self, received: u64) {
        *self.resend_after.lock() = Some(received);
    }

    /// What a new stream sends first. Taken once, as the stream starts, after the stream it
    /// replaces wrote its last frame.
    pub(crate) fn take_resend(&self) -> Result<Vec<OutboundPacket>, TailError> {
        match self.resend_after.lock().take() {
            Some(received) => self.journal.lock().tail_after(received),
            None => Ok(Vec::new()),
        }
    }

    /// A stream starts while the session had abandoned `abandoned` rekey rounds.
    pub(crate) fn stream_started(&self, abandoned: u64) {
        self.abandoned_at_start.store(abandoned, Ordering::SeqCst);
    }

    /// Whether no rekey round was abandoned since the current stream started, now that the
    /// session has abandoned `abandoned`. A round abandoned on one end while the other may still
    /// finish it would leave the ends a key version apart; such a session is not reattached.
    pub(crate) fn rekey_settled(&self, abandoned: u64) -> bool {
        abandoned == self.abandoned_at_start.load(Ordering::SeqCst)
    }
}
