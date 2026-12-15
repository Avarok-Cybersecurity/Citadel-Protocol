use super::*;
use citadel_io::tokio;
use std::io;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn up(s: &str) -> InterfaceAddr {
    InterfaceAddr {
        ip: ip(s),
        up: true,
        loopback: false,
    }
}

fn lo(s: &str) -> InterfaceAddr {
    InterfaceAddr {
        ip: ip(s),
        up: true,
        loopback: true,
    }
}

/// A LAN-only machine: a wired, a link-local and a ULA address, loopback, and a down interface.
fn lan() -> Vec<InterfaceAddr> {
    vec![
        lo("127.0.0.1"),
        lo("::1"),
        up("169.254.10.20"),
        up("192.168.1.23"),
        up("fe80::1"),
        up("fd00::23"),
        InterfaceAddr {
            up: false,
            ..up("10.0.0.9")
        },
    ]
}

#[test]
fn the_route_probe_is_offered_when_it_answers() {
    let chosen = choose(Some(ip("10.1.1.1")), Some(ip("2001:db8::1")), &lan(), false);
    assert_eq!(chosen, vec![ip("10.1.1.1"), ip("2001:db8::1")]);
}

#[test]
fn without_a_route_the_interfaces_addresses_are_offered() {
    let chosen = choose(None, None, &lan(), false);
    assert_eq!(
        chosen,
        vec![ip("192.168.1.23"), ip("fd00::23"), ip("169.254.10.20")]
    );
}

#[test]
fn only_the_family_without_a_route_falls_back() {
    let chosen = choose(Some(ip("10.1.1.1")), None, &lan(), false);
    assert_eq!(chosen, vec![ip("10.1.1.1"), ip("fd00::23")]);
}

#[test]
fn link_local_is_ranked_last() {
    let interfaces = [up("169.254.1.1"), up("203.0.113.5"), up("10.0.0.2")];
    let chosen = choose(None, None, &interfaces, false);
    assert_eq!(chosen.last(), Some(&ip("169.254.1.1")));
    assert_eq!(chosen.len(), 3);
}

#[test]
fn an_ipv6_link_local_address_is_never_offered() {
    assert!(choose(None, None, &[up("fe80::abcd")], false).is_empty());
}

#[test]
fn no_route_and_no_interfaces_offers_nothing_outside_local_testing() {
    let only_loopback = [lo("127.0.0.1"), lo("::1")];
    assert!(choose(None, None, &only_loopback, false).is_empty());
    assert!(choose(None, None, &[], false).is_empty());
}

#[test]
fn no_route_and_no_interfaces_offers_loopback_in_local_testing() {
    assert_eq!(choose(None, None, &[], true), vec![ip("127.0.0.1")]);
}

#[test]
fn local_testing_adds_no_loopback_when_there_is_an_address() {
    assert_eq!(
        choose(None, None, &[up("192.168.1.23")], true),
        vec![ip("192.168.1.23")]
    );
}

/// A machine whose route probe finds nothing; its interfaces are `interfaces`.
struct NoRoute(io::Result<Vec<InterfaceAddr>>);

impl AddressSource for NoRoute {
    async fn route(&self, _ipv6: bool) -> Option<IpAddr> {
        None
    }

    fn interfaces(&self) -> io::Result<Vec<InterfaceAddr>> {
        match &self.0 {
            Ok(list) => Ok(list.clone()),
            Err(err) => Err(io::Error::new(err.kind(), err.to_string())),
        }
    }
}

#[tokio::test]
async fn a_failed_probe_reads_the_interfaces() {
    let chosen = local_ips_from(&NoRoute(Ok(lan())), false).await;
    assert_eq!(
        chosen,
        vec![ip("192.168.1.23"), ip("fd00::23"), ip("169.254.10.20")]
    );
}

#[tokio::test]
async fn interfaces_that_cannot_be_listed_leave_only_the_local_testing_loopback() {
    let unlisted = || NoRoute(Err(io::Error::other("no getifaddrs")));
    assert!(local_ips_from(&unlisted(), false).await.is_empty());
    assert_eq!(
        local_ips_from(&unlisted(), true).await,
        vec![ip("127.0.0.1")]
    );
}
