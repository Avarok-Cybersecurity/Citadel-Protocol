//! Choosing a TURN server when several are configured, over UDP, TCP and TLS.
//!
//! A network that drops UDP answers nothing, and a retransmitting request takes seconds to find
//! that out, so servers are raced: the next one starts [`STAGGER`] after the previous, or as soon
//! as everything already started has failed, and the first allocation wins (the connection
//! attempts of RFC 8305, applied to allocations). One server of each transport is tried before a
//! second of any, so a list with many UDP entries still reaches TLS at once.

use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use futures::stream::{FuturesUnordered, StreamExt};

use super::client::TurnAllocation;
use super::config::{TurnServerCredential, TurnTransport};
use super::transport;

/// How long an attempt runs alone before the next joins it. An allocation is two or three round
/// trips (the unauthenticated request, then the authenticated one), so a reachable server
/// usually answers first and no second allocation is opened.
const STAGGER: Duration = Duration::from_millis(500);

/// Which transports lead, among servers that could all be tried.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TransportOrder {
    /// UDP, then TLS, then TCP: the lowest delay first, then what a strict firewall lets through.
    UdpFirst,
    /// TLS, TCP, then UDP: for a peer that has seen its UDP fail.
    StreamFirst,
}

impl TransportOrder {
    fn transports(self) -> [TurnTransport; 3] {
        use TurnTransport::{Tcp, Tls, Udp};
        match self {
            TransportOrder::UdpFirst => [Udp, Tls, Tcp],
            TransportOrder::StreamFirst => [Tls, Tcp, Udp],
        }
    }
}

/// One server of each transport in turn, keeping the configured order within a transport.
fn interleaved<'a>(
    servers: &[&'a TurnServerCredential],
    order: TransportOrder,
) -> Vec<&'a TurnServerCredential> {
    let mut lanes = order.transports().map(|transport| {
        let of_transport = move |s: &&&TurnServerCredential| s.url.transport == transport;
        servers.iter().filter(of_transport).copied()
    });
    let mut out = Vec::with_capacity(servers.len());
    while out.len() < servers.len() {
        out.extend(lanes.iter_mut().filter_map(Iterator::next));
    }
    out
}

impl TurnAllocation {
    /// Connects to `server` at whichever of its addresses answers first and allocates a UDP
    /// relay. `tls` must be `Some` for `turns:` URLs.
    pub async fn allocate(
        server: &TurnServerCredential,
        tls: Option<Arc<rustls::ClientConfig>>,
    ) -> io::Result<Self> {
        let addrs = transport::resolve(&server.url).await?;
        let attempts = addrs
            .into_iter()
            .map(|addr| Self::allocate_at(server, addr, tls.clone()));
        staggered(attempts, STAGGER)
            .await
            .unwrap_or_else(|| Err(no_server()))
    }
}

/// Allocates on whichever of `servers` answers first, trying them as the module documentation
/// says. The error is the first attempt's.
pub async fn allocate_first(
    servers: &[&TurnServerCredential],
    tls: Option<Arc<rustls::ClientConfig>>,
    order: TransportOrder,
) -> io::Result<TurnAllocation> {
    // Owned, so that the returned future is `Send` whatever its caller borrowed.
    let servers: Vec<_> = interleaved(servers, order).into_iter().cloned().collect();
    let attempts = servers.into_iter().map(|server| {
        let tls = tls.clone();
        async move {
            let allocated = TurnAllocation::allocate(&server, tls).await;
            if let Err(err) = &allocated {
                log::warn!(target: "citadel", "[TURN] allocation via {}:{} ({:?}) failed: {err}", server.url.host, server.url.port, server.url.transport);
            }
            allocated
        }
    });
    staggered(attempts, STAGGER)
        .await
        .unwrap_or_else(|| Err(no_server()))
}

fn no_server() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        "no TURN server with unexpired credentials and an address",
    )
}

/// The first success among `attempts`, starting each `stagger` after the one before it, or at
/// once when every started one has failed. `None` when there are no attempts; otherwise, when
/// all fail, the failure of the first: the preferred one, whose reason says most. The attempts
/// still running when one succeeds are dropped.
async fn staggered<T, F: Future<Output = io::Result<T>>>(
    attempts: impl Iterator<Item = F>,
    stagger: Duration,
) -> Option<io::Result<T>> {
    let mut waiting = attempts.enumerate().fuse().peekable();
    let mut running = FuturesUnordered::new();
    let mut first_failure: Option<(usize, io::Error)> = None;
    loop {
        match waiting.next() {
            Some((index, attempt)) => running.push(async move { (index, attempt.await) }),
            None if running.is_empty() => return first_failure.map(|(_, err)| Err(err)),
            None => {}
        }
        let more = waiting.peek().is_some();
        let head_start = citadel_io::tokio::time::sleep(stagger);
        citadel_io::tokio::pin!(head_start);
        loop {
            citadel_io::tokio::select! {
                Some((index, done)) = running.next() => match done {
                    Ok(won) => return Some(Ok(won)),
                    Err(err) if first_failure.as_ref().is_none_or(|(i, _)| index < *i) => {
                        first_failure = Some((index, err));
                    }
                    Err(_) => {}
                },
                () = &mut head_start, if more => break,
                else => break,
            }
            if running.is_empty() {
                break;
            }
        }
    }
}

#[cfg(test)]
#[path = "race_tests.rs"]
mod tests;
