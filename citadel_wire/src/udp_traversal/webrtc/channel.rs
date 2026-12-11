//! An open data channel, as the code that uses it sees it, and the driver's end of the same.

use std::io;

use citadel_io::tokio::sync::{mpsc, oneshot};

use super::super::webrtc_types::RtcChannelKind;

/// Messages that may wait between a channel's user and its driver.
const QUEUE: usize = 256;
/// Datagrams that may wait for the driver. Few, so whoever sends them learns that the link is full
/// while there is still a choice of what to leave out.
const DATAGRAMS: usize = 2;

/// An open channel. Dropping it closes it, and the peer sees it close.
pub struct RtcChannel {
    /// One message each. It is full while the link is.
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

pub(super) fn channel_pair(kind: RtcChannelKind) -> (ChannelPort, OpeningChannel) {
    let (sender, outbound) = mpsc::channel(match kind {
        RtcChannelKind::Reliable => QUEUE,
        RtcChannelKind::Unreliable => DATAGRAMS,
    });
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
