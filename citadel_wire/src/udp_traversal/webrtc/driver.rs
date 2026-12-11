//! Runs a peer connection: moves datagrams between [`Paths`] and [`Connection`], and messages
//! between the connection and its channels, until either end is done.

use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use citadel_io::tokio;
use citadel_io::tokio::sync::watch;

use super::super::webrtc_types::{RtcChannelKind, RtcRoute};
use super::channel::ChannelPort;
use super::connection::{Connection, Step};
use super::paths::{Arrived, Paths};

pub(super) struct Driver {
    pub(super) connection: Connection,
    pub(super) paths: Paths,
    pub(super) reliable: ChannelPort,
    /// `None` when the peers agreed on no datagrams.
    pub(super) unreliable: Option<ChannelPort>,
    pub(super) route: watch::Sender<Option<RtcRoute>>,
    /// The peer the relay has been given a channel to.
    pub(super) relayed_to: Option<SocketAddr>,
}

/// How long a connection this side is done with waits for the peer to have all of it.
const LINGER: Duration = Duration::from_secs(5);

/// A queue's next message; never, once there is no queue.
async fn next(port: &mut Option<ChannelPort>) -> Option<Vec<u8>> {
    match port {
        Some(port) => port.outbound.recv().await,
        None => std::future::pending().await,
    }
}

enum Flushed {
    Until(Instant),
    Ended,
}

/// Who ended the connection.
enum End {
    Here,
    Peer,
}

impl Driver {
    pub(super) async fn run(mut self) {
        let ended = match self.carry().await {
            // The channel's user is gone, but not before what it wrote has arrived.
            Ok(End::Here) => match tokio::time::timeout(LINGER, self.settle()).await {
                Ok(settled) => settled,
                Err(_) => Ok(()),
            },
            Ok(End::Peer) => Ok(()),
            Err(err) => Err(err),
        };
        if let Err(err) = ended {
            log::warn!(target: "citadel", "[WebRTC] the connection failed: {err}");
        }
        self.connection.close();
        let _ = self.flush().await;
    }

    async fn carry(&mut self) -> io::Result<End> {
        let mut held: Option<Vec<u8>> = None;
        loop {
            let Flushed::Until(deadline) = self.flush().await? else {
                return Ok(End::Peer);
            };
            if let Some(message) = held.take() {
                match self.connection.send(RtcChannelKind::Reliable, &message)? {
                    true => continue,
                    false => held = Some(message),
                }
            }
            tokio::select! {
                // Arrivals first: what they acknowledge makes room for what waits.
                biased;
                arrived = self.paths.recv() => self.take(arrived?),
                _ = tokio::time::sleep_until(deadline.into()) => self.connection.tick(Instant::now())?,
                datagram = next(&mut self.unreliable) => match datagram {
                    // Refused when it could only be late; shed, as a congested socket would.
                    Some(datagram) => { let _ = self.connection.send(RtcChannelKind::Unreliable, &datagram); }
                    None => self.unreliable = None,
                },
                message = self.reliable.outbound.recv(), if held.is_none() => match message {
                    Some(message) => held = Some(message),
                    None => return Ok(End::Here),
                },
            }
        }
    }

    async fn settle(&mut self) -> io::Result<()> {
        loop {
            let Flushed::Until(deadline) = self.flush().await? else {
                return Ok(());
            };
            if self.connection.delivered() {
                return Ok(());
            }
            tokio::select! {
                arrived = self.paths.recv() => self.take(arrived?),
                _ = tokio::time::sleep_until(deadline.into()) => self.connection.tick(Instant::now())?,
            }
        }
    }

    fn take(&mut self, arrived: Arrived) {
        self.connection
            .receive(Instant::now(), arrived.from, arrived.to, &arrived.bytes);
    }

    /// Does everything the connection wants done now.
    async fn flush(&mut self) -> io::Result<Flushed> {
        loop {
            match self.connection.poll()? {
                Step::Wait(deadline) => return Ok(Flushed::Until(deadline)),
                Step::Ended => return Ok(Flushed::Ended),
                Step::Send(transmit) => {
                    self.paths.send(&transmit).await;
                    let peer = self.connection.route.relayed_to();
                    if peer != self.relayed_to {
                        self.relayed_to = peer;
                        self.paths.bind(peer);
                    }
                }
                Step::Opened(kind) => {
                    self.route.send_replace(self.connection.route.kind());
                    if let Some(port) = self.port(kind) {
                        port.opened();
                    }
                }
                Step::Message(RtcChannelKind::Reliable, message) => {
                    self.reliable.deliver(message).await
                }
                Step::Message(RtcChannelKind::Unreliable, message) => {
                    if let Some(port) = self.port(RtcChannelKind::Unreliable) {
                        port.deliver_or_shed(message);
                    }
                }
                // The primary stream's end is the connection's.
                Step::Closed(RtcChannelKind::Reliable) => return Ok(Flushed::Ended),
                Step::Closed(RtcChannelKind::Unreliable) => {
                    if let Some(port) = self.port(RtcChannelKind::Unreliable) {
                        port.closed();
                    }
                }
            }
        }
    }

    fn port(&mut self, kind: RtcChannelKind) -> Option<&mut ChannelPort> {
        match kind {
            RtcChannelKind::Reliable => Some(&mut self.reliable),
            RtcChannelKind::Unreliable => self.unreliable.as_mut(),
        }
    }
}
