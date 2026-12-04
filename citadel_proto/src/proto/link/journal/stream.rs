//! One stream's share of the session's journal: the generation its reader and writer run in, and
//! what it sends first.

use citadel_crypt::ratchets::Ratchet;
use citadel_io::NetworkError;

use super::resume::abandoned_rounds;
use super::LinkLedger;
use crate::proto::misc::platform_ops::PlatformOps;
use crate::proto::outbound_sender::OutboundPacket;
use crate::proto::session::CitadelSession;

pub(crate) struct StreamJournal<'a> {
    ledger: Option<&'a LinkLedger>,
    /// The generation the stream's reader counts in; `None` on a legacy node.
    pub(crate) generation: Option<u64>,
    resend: Vec<OutboundPacket>,
}

impl<'a> StreamJournal<'a> {
    /// Starts a stream of `session`: after a reattach, takes the frames to send again. Fails when
    /// the journal let one go since the reattach was answered: the session cannot carry on whole.
    pub(crate) fn start<R: Ratchet, T: PlatformOps>(
        session: &'a CitadelSession<R, T>,
    ) -> Result<Self, NetworkError> {
        let Some(ledger) = session.link.ledger() else {
            return Ok(Self {
                ledger: None,
                generation: None,
                resend: Vec::new(),
            });
        };
        let resend = ledger.take_resend().map_err(|err| {
            NetworkError::msg(format!(
                "the reattached stream cannot send again what was lost: {err:?}"
            ))
        })?;
        if !resend.is_empty() {
            log::info!(target: "citadel", "C2S session {:?} sends {} frame(s) again over its reattached stream", session.session_cid.get(), resend.len());
        }
        ledger.stream_started(abandoned_rounds(session));
        Ok(Self {
            ledger: Some(ledger),
            generation: Some(ledger.generation()),
            resend,
        })
    }

    /// The writer's part: what it sends first, and the ledger it records into.
    pub(crate) fn writer(&mut self) -> Option<WriterJournal<'a>> {
        Some(WriterJournal {
            ledger: self.ledger?,
            generation: self.generation?,
            resend: std::mem::take(&mut self.resend),
        })
    }
}

pub(crate) struct WriterJournal<'a> {
    ledger: &'a LinkLedger,
    generation: u64,
    resend: Vec<OutboundPacket>,
}

impl WriterJournal<'_> {
    /// The frames a reattach sends again, ahead of anything queued. They keep the sequence numbers
    /// they were first sent with and are not recorded again.
    pub(crate) fn take_resend(&mut self) -> Vec<OutboundPacket> {
        std::mem::take(&mut self.resend)
    }

    /// Records a frame the writer took. `false`: a reattach fenced this stream, and the frame,
    /// already recorded, is sent over the stream that replaced it instead.
    pub(crate) fn took(&self, packet: &OutboundPacket) -> bool {
        self.ledger.record(packet);
        !self.ledger.is_fenced(self.generation)
    }
}
