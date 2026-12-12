//! What a connection sends on its channels, and when the one for datagrams takes another.

use std::io;
use std::time::Instant;

use super::super::webrtc_types::RtcChannelKind;
use super::connection::{failed, Connection};
use super::limits::most_buffered;

impl Connection {
    /// Queues one message; `false` when the channel holds as much as it should already.
    pub(super) fn send(&mut self, kind: RtcChannelKind, message: &[u8]) -> io::Result<bool> {
        let mut channel = self
            .id(kind)
            .and_then(|id| self.rtc.channel(id))
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "the channel is closed"))?;
        if channel.buffered_amount() + message.len() > most_buffered(kind) {
            return Ok(false);
        }
        channel
            .write(true, message)
            .map_err(|e| failed("the WebRTC channel", e))
    }

    /// Queues one datagram. Refused only past what the channel may ever hold, and shed then, as a
    /// congested socket would.
    pub(super) fn send_datagram(&mut self, now: Instant, datagram: &[u8]) -> io::Result<()> {
        if self.send(RtcChannelKind::Unreliable, datagram)? {
            self.window.sent(now, datagram.len());
        }
        Ok(())
    }

    /// Whether the link takes another datagram now, rather than have it wait behind others.
    pub(super) fn takes_datagrams(&mut self, now: Instant) -> bool {
        let Some(buffered) = self.buffered(RtcChannelKind::Unreliable) else {
            return false;
        };
        self.window.released(now, buffered);
        self.window.has_room(buffered)
    }

    fn buffered(&mut self, kind: RtcChannelKind) -> Option<usize> {
        let id = self.id(kind)?;
        Some(self.rtc.channel(id)?.buffered_amount())
    }
}
