//! Which of this device's addresses a peer is offered: what the route probe finds in each IP
//! family, and where it finds nothing, what the interfaces hold.
//!
//! The probe asks the OS which address it would send to a public host from, so it answers only
//! while there is a default route. A LAN-only or offline machine, or one whose route drops for a
//! moment, has none; its interfaces still have addresses a peer on the same network, or the same
//! machine, can reach. [`choose`] decides from what the two sources report and does no I/O.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};

/// An address on one of this device's interfaces, as the OS lists it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InterfaceAddr {
    pub ip: IpAddr,
    pub up: bool,
    pub loopback: bool,
}

/// Where this device's addresses are read from.
pub trait AddressSource {
    /// The address this device sends to a public host from, in the family `ipv6` names; `None`
    /// without a route to one.
    fn route(&self, ipv6: bool) -> impl Future<Output = Option<IpAddr>> + Send;
    /// Every address on every interface.
    fn interfaces(&self) -> std::io::Result<Vec<InterfaceAddr>>;
}

/// The OS's own answers.
pub struct SystemAddresses;

impl AddressSource for SystemAddresses {
    fn route(&self, ipv6: bool) -> impl Future<Output = Option<IpAddr>> + Send {
        async_ip::get_internal_ip(ipv6)
    }

    fn interfaces(&self) -> std::io::Result<Vec<InterfaceAddr>> {
        Ok(if_addrs::get_if_addrs()?
            .into_iter()
            .map(|interface| InterfaceAddr {
                ip: interface.ip(),
                up: interface.is_oper_up(),
                loopback: interface.is_loopback(),
            })
            .collect())
    }
}

/// How readily a peer reaches an address: lower first; `None` is never offered.
fn rank(ip: IpAddr) -> Option<u8> {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return None;
    }
    match ip {
        IpAddr::V4(v4) if v4.is_link_local() => Some(1),
        // An IPv6 link-local address is bound only with its interface's scope, which an `IpAddr`
        // does not carry: a socket on it would never open.
        IpAddr::V6(v6) if v6.is_unicast_link_local() => None,
        _ => Some(0),
    }
}

/// The addresses to offer: in each family, the probe's answer, or failing that the interfaces'
/// usable addresses; link-local last. With nothing at all, loopback, and only when the run is a
/// localhost test (`local_testing`), whose peers all share this machine.
pub fn choose(
    route_v4: Option<IpAddr>,
    route_v6: Option<IpAddr>,
    interfaces: &[InterfaceAddr],
    local_testing: bool,
) -> Vec<IpAddr> {
    let family = |route: Option<IpAddr>, ipv6: bool| -> Vec<IpAddr> {
        match route {
            Some(ip) => vec![ip],
            None => interfaces
                .iter()
                .filter(|a| a.up && !a.loopback && a.ip.is_ipv6() == ipv6)
                .map(|a| a.ip)
                .collect(),
        }
    };
    let mut chosen: Vec<(u8, IpAddr)> = Vec::new();
    for ip in family(route_v4, false)
        .into_iter()
        .chain(family(route_v6, true))
    {
        if let Some(rank) = rank(ip) {
            if !chosen.iter().any(|(_, seen)| *seen == ip) {
                chosen.push((rank, ip));
            }
        }
    }
    chosen.sort_by_key(|(rank, _)| *rank);
    let mut chosen: Vec<IpAddr> = chosen.into_iter().map(|(_, ip)| ip).collect();
    if chosen.is_empty() && local_testing {
        chosen.push(IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
    chosen
}

/// This device's addresses a peer may reach it at, read from `source`.
pub async fn local_ips_from(source: &impl AddressSource, local_testing: bool) -> Vec<IpAddr> {
    let (v4, v6) = futures::future::join(source.route(false), source.route(true)).await;
    let interfaces = if v4.is_some() && v6.is_some() {
        Vec::new()
    } else {
        source.interfaces().unwrap_or_else(|err| {
            log::warn!(target: "citadel", "[WebRTC] the interfaces could not be listed: {err}");
            Vec::new()
        })
    };
    choose(v4, v6, &interfaces, local_testing)
}

/// This device's addresses a peer may reach it at.
pub async fn local_ips() -> Vec<IpAddr> {
    local_ips_from(&SystemAddresses, cfg!(feature = "localhost-testing")).await
}

#[cfg(test)]
#[path = "addresses_tests.rs"]
mod tests;
