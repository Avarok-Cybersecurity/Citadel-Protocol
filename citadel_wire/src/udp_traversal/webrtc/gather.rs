//! Which addresses a peer may reach this node at: ICE candidates and the sockets behind them.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::SystemTime;

use citadel_io::time::{timeout, Duration};
use citadel_io::tokio::net::UdpSocket;
use str0m::Candidate;

use super::connection::failed;
use super::paths::Paths;
use crate::exports::tokio_rustls::rustls;
use crate::nat_identification::NatType;
use crate::stun_servers::StunServers;
use crate::udp_traversal::turn_relay::{
    allocate_first, TransportOrder, TurnAllocation, TurnServerCredential,
};

/// How long an end with addresses of its own waits for a relay as well: what a browser waits.
const RELAY_PATIENCE: Duration = Duration::from_secs(4);

/// The TURN servers a relayed path may use, and the TLS their `turns:` forms are checked with.
#[derive(Clone)]
pub struct RelaySource {
    pub servers: Vec<TurnServerCredential>,
    pub tls: Arc<rustls::ClientConfig>,
}

/// How a peer may reach this node.
#[derive(Clone)]
pub enum RtcReach {
    /// Through a relay only: no address of this device is offered, and no socket of it listens.
    RelayOnly(RelaySource),
    /// At this device's own addresses, the public one `stun_servers` observe, and a relay when
    /// there is one.
    Any {
        local_ips: Vec<IpAddr>,
        stun_servers: StunServers,
        relay: Option<RelaySource>,
    },
}

/// This device's addresses a peer may reach it at: the one it sends from in each IP family.
pub async fn local_ips() -> Vec<IpAddr> {
    let (v4, v6) = futures::future::join(
        async_ip::get_internal_ip(false),
        async_ip::get_internal_ip(true),
    )
    .await;
    v4.into_iter().chain(v6).collect()
}

async fn allocate(relay: RelaySource) -> io::Result<TurnAllocation> {
    let now = SystemTime::now();
    let usable: Vec<_> = relay
        .servers
        .iter()
        .filter(|server| !server.is_expired_at(now))
        .collect();
    allocate_first(&usable, Some(relay.tls.clone()), TransportOrder::UdpFirst).await
}

fn relayed(allocation: &TurnAllocation) -> io::Result<Candidate> {
    let leg = allocation
        .local_addr()
        .ok_or_else(|| io::Error::other("the TURN allocation has no local address"))?;
    Candidate::relayed(allocation.relayed_addr(), leg, "udp")
        .map_err(|e| failed("the relayed address", e))
}

/// A socket on `ip`, and the candidates it answers at.
async fn listen(
    ip: IpAddr,
    stun_servers: &StunServers,
) -> io::Result<(SocketAddr, UdpSocket, Vec<Candidate>)> {
    let socket = UdpSocket::bind(SocketAddr::new(ip, 0)).await?;
    let local = socket.local_addr()?;
    let mut candidates =
        vec![Candidate::host(local, "udp").map_err(|e| failed("a local address", e))?];
    let seen = NatType::get_reflexive_addr(&socket, stun_servers).await;
    if let Some(public) = seen.filter(|public| *public != local) {
        candidates.push(
            Candidate::server_reflexive(public, local, "udp")
                .map_err(|e| failed("the public address", e))?,
        );
    }
    Ok((local, socket, candidates))
}

pub(super) async fn gather(reach: RtcReach) -> io::Result<(Paths, Vec<Candidate>)> {
    let (local_ips, stun_servers, relay) = match reach {
        RtcReach::RelayOnly(relay) => {
            let allocation = allocate(relay).await?;
            let candidate = relayed(&allocation)?;
            return Ok((Paths::new(Vec::new(), Some(allocation)), vec![candidate]));
        }
        RtcReach::Any {
            local_ips,
            stun_servers,
            relay,
        } => (local_ips, stun_servers, relay),
    };
    let listening =
        futures::future::join_all(local_ips.iter().map(|ip| listen(*ip, &stun_servers)));
    let allocating = async {
        match relay {
            Some(relay) => Some(
                timeout(RELAY_PATIENCE, allocate(relay))
                    .await
                    .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into())),
            ),
            None => None,
        }
    };
    let (listening, allocated) = futures::future::join(listening, allocating).await;

    let mut candidates = Vec::new();
    let mut sockets = Vec::new();
    let mut refused = None;
    for (ip, listening) in local_ips.iter().zip(listening) {
        match listening {
            Ok((local, socket, at)) => {
                candidates.extend(at);
                sockets.push((local, socket));
            }
            Err(err) => {
                log::warn!(target: "citadel", "[WebRTC] not listening on {ip}: {err}");
                refused = Some(err);
            }
        }
    }
    let allocation = match allocated {
        Some(Ok(allocation)) => {
            candidates.push(relayed(&allocation)?);
            Some(allocation)
        }
        Some(Err(err)) => {
            log::warn!(target: "citadel", "[WebRTC] no relay ({err}); only direct paths are tried");
            refused = Some(err);
            None
        }
        None => None,
    };
    if candidates.is_empty() {
        return Err(refused.unwrap_or_else(|| io::Error::other("no address to offer the peer")));
    }
    Ok((Paths::new(sockets, allocation), candidates))
}

#[cfg(test)]
#[path = "gather_tests.rs"]
mod tests;
