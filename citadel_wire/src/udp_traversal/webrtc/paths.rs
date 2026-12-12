//! The sockets a peer connection sends from: one per local address, and a TURN allocation.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::task::{Context, Poll};

use citadel_io::tokio::io::ReadBuf;
use citadel_io::tokio::net::UdpSocket;
use str0m::net::Transmit;

use super::super::turn_relay::TurnAllocation;

/// The largest UDP datagram; DTLS records for SCTP stay near the path MTU.
const MAX_DATAGRAM: usize = 65_535;

pub(super) struct Paths {
    sockets: Vec<(SocketAddr, UdpSocket)>,
    relay: Option<Arc<TurnAllocation>>,
    buffer: Vec<u8>,
}

/// A datagram, the address it came from, and the one of ours it came to.
pub(super) struct Arrived {
    pub(super) from: SocketAddr,
    pub(super) to: SocketAddr,
    pub(super) bytes: Vec<u8>,
}

impl Paths {
    pub(super) fn new(
        sockets: Vec<(SocketAddr, UdpSocket)>,
        relay: Option<TurnAllocation>,
    ) -> Self {
        Self {
            sockets,
            relay: relay.map(Arc::new),
            buffer: vec![0; MAX_DATAGRAM],
        }
    }

    /// Lets the relay forward what comes from `ips`. Each is asked for alone, because a server
    /// refuses the whole request for one private address, and the others are still wanted.
    pub(super) fn permit(&self, ips: impl IntoIterator<Item = IpAddr>) {
        let Some(relay) = &self.relay else { return };
        for ip in ips {
            let relay = relay.clone();
            citadel_io::tokio::spawn(async move {
                if let Err(err) = relay.create_permissions(&[ip]).await {
                    log::debug!(target: "citadel", "[WebRTC] the relay does not forward from {ip}: {err}");
                }
            });
        }
    }

    /// Moves what the relay carries to `peer` onto a channel, which costs 4 bytes a datagram
    /// where an indication costs 36.
    pub(super) fn bind(&self, peer: Option<SocketAddr>) {
        let (Some(relay), Some(peer)) = (self.relay.clone(), peer) else {
            return;
        };
        citadel_io::tokio::spawn(async move {
            if let Err(err) = relay.bind_channel(peer).await {
                log::debug!(target: "citadel", "[WebRTC] no relay channel to {peer}: {err}");
            }
        });
    }

    /// Sends one datagram. ICE tries pairs that cannot work (an address family this device lacks,
    /// a peer the relay refuses), so a failure is that pair's and is left to ICE.
    pub(super) async fn send(&self, transmit: &Transmit) {
        let (from, to) = (transmit.source, transmit.destination);
        let sent = match &self.relay {
            Some(relay) if relay.relayed_addr() == from => relay.send_to(to, &transmit.contents),
            _ => match self.sockets.iter().find(|(addr, _)| *addr == from) {
                Some((_, socket)) => socket.send_to(&transmit.contents, to).await.map(|_| ()),
                None => Err(io::Error::from(io::ErrorKind::AddrNotAvailable)),
            },
        };
        if let Err(err) = sent {
            log::trace!(target: "citadel", "[WebRTC] {from} -> {to}: {err}");
        }
    }

    pub(super) async fn recv(&mut self) -> io::Result<Arrived> {
        std::future::poll_fn(|cx| self.poll_recv(cx)).await
    }

    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Arrived>> {
        for (to, socket) in &self.sockets {
            let mut buffer = ReadBuf::new(&mut self.buffer);
            // An error here is an ICMP answer to an earlier send, not the socket's end.
            while let Poll::Ready(received) = socket.poll_recv_from(cx, &mut buffer) {
                if let Ok(from) = received {
                    return Poll::Ready(Ok(Arrived {
                        from,
                        to: *to,
                        bytes: buffer.filled().to_vec(),
                    }));
                }
            }
        }
        let Some(relay) = &self.relay else {
            return Poll::Pending;
        };
        match relay.poll_recv_from(cx) {
            Poll::Ready(Ok((from, bytes))) => Poll::Ready(Ok(Arrived {
                from,
                to: relay.relayed_addr(),
                bytes,
            })),
            Poll::Ready(Err(err)) if self.sockets.is_empty() => Poll::Ready(Err(err)),
            // The relay is gone; the sockets may still carry the connection.
            Poll::Ready(Err(_)) => {
                self.relay = None;
                Poll::Pending
            }
            Poll::Pending => Poll::Pending,
        }
    }
}
