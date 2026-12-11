//! An open data channel, as the code that uses it sees it, and the driver's end of the same.

use std::io;

use citadel_io::tokio::sync::{mpsc, oneshot};

/// Messages that may wait between a channel's user and its driver. A full reliable queue makes
/// the writer wait; a full unreliable one sheds.
const QUEUE: usize = 256;

/// An open channel. Dropping it closes it, and the peer sees it close.
pub struct RtcChannel {
    /// One message each. On the unreliable channel, send with `try_send`: waiting only makes a
    /// datagram late.
    pub sender: mpsc::Sender<Vec<u8>>,
    /// Ends when the channel or the connection does.
    pub messages: mpsc::Receiver<Vec<u8>>,
}

/// The driver's end of one channel.
pub(super) struct ChannelPort {
    pub(super) outbound: mpsc::Receiver<Vec<u8>>,
    inbound: Option<mpsc::Sender<Vec<u8>>>,
    opened: Option<oneshot::Sender<()>>,
}

/// A channel not open yet.
pub(super) struct OpeningChannel {
    channel: RtcChannel,
    opened: oneshot::Receiver<()>,
}

pub(super) fn channel_pair() -> (ChannelPort, OpeningChannel) {
    let (sender, outbound) = mpsc::channel(QUEUE);
    let (inbound, messages) = mpsc::channel(QUEUE);
    let (opened_tx, opened) = oneshot::channel();
    (
        ChannelPort {
            outbound,
            inbound: Some(inbound),
            opened: Some(opened_tx),
        },
        OpeningChannel {
            channel: RtcChannel { sender, messages },
            opened,
        },
    )
}

impl OpeningChannel {
    pub(super) async fn open(self) -> io::Result<RtcChannel> {
        self.opened.await.map_err(|_| {
            io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "the WebRTC connection ended before its channel opened",
            )
        })?;
        Ok(self.channel)
    }
}

impl ChannelPort {
    pub(super) fn opened(&mut self) {
        if let Some(opened) = self.opened.take() {
            let _ = opened.send(());
        }
    }

    /// Hands over a message in order, waiting for room: the peer's sends slow to what is read.
    pub(super) async fn deliver(&mut self, message: Vec<u8>) {
        if let Some(inbound) = &self.inbound {
            if inbound.send(message).await.is_err() {
                self.inbound = None;
            }
        }
    }

    /// Hands over a datagram, or sheds it when its reader is behind.
    pub(super) fn deliver_or_shed(&mut self, message: Vec<u8>) {
        if let Some(inbound) = &self.inbound {
            let _ = inbound.try_send(message);
        }
    }

    pub(super) fn closed(&mut self) {
        self.inbound = None;
        self.opened = None;
    }
}
