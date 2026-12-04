//! The receiving end's count of a session's frames, and the fence a reattach puts up.
//!
//! A server can take a reattach while the stream it replaces still reads: it never heard that
//! stream end. The count it reports must be final, so reporting it fences the stream it was read
//! from: [`Inbound::fence`] moves the generation on, and a reader of an older generation counts
//! and passes on nothing more. The client's frames still on that stream are sent again over the
//! new one, after the count the server reported.

/// One end's count of the frames it has received, and when it last acknowledged them.
#[derive(Debug, Default)]
pub(crate) struct Inbound {
    generation: u64,
    received: u64,
    acked: u64,
}

/// A frame counted.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Counted {
    /// Due to be acknowledged with this count, every `ack_every` frames.
    pub(crate) ack: Option<u64>,
}

impl Inbound {
    /// The generation a stream's reader starts in.
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    /// Counts a frame read in `generation`. `None` when a reattach fenced that generation: the
    /// frame is not counted, and must not be passed on.
    pub(crate) fn count(&mut self, generation: u64, ack_every: u32) -> Option<Counted> {
        if generation != self.generation {
            return None;
        }
        self.received += 1;
        let due = self.received - self.acked >= u64::from(ack_every);
        if due {
            self.acked = self.received;
        }
        Some(Counted {
            ack: due.then_some(self.received),
        })
    }

    /// Ends the current generation and returns the final count of frames received.
    pub(crate) fn fence(&mut self) -> u64 {
        self.generation += 1;
        self.received
    }

    #[cfg(test)]
    pub(crate) fn received(&self) -> u64 {
        self.received
    }
}
