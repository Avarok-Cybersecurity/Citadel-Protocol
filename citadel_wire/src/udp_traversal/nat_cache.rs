//! The local NAT, identified once per network instead of once per hole punch.
//!
//! Identifying the NAT costs three STUN round trips and an external-IP lookup (up to
//! `IDENTIFY_TIMEOUT`), and its answer is a fact about the host's network, not about one punch.
//! A punch reuses the last identification while the network it was made on is still the one the
//! host is on and it is younger than [`NAT_CACHE_TTL`]. The network is told by the host's
//! internal IPv4 address (a routing lookup: no packet leaves the host) and the STUN servers asked.
//!
//! A failed identification is never kept, and a punch that fails drops what was kept, so the next
//! punch identifies afresh: a stale answer costs at most one failed punch.

use crate::nat_identification::NatType;
use crate::stun_servers::StunServers;
use citadel_io::time::Instant;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Duration;

/// How long an identification is reused on an unchanged network.
pub const NAT_CACHE_TTL: Duration = Duration::from_secs(120);

/// The network an identification was made on.
#[derive(Clone, PartialEq, Eq)]
pub struct NetworkKey {
    internal_ip: IpAddr,
    stun_servers: StunServers,
}

impl NetworkKey {
    pub fn new(internal_ip: IpAddr, stun_servers: StunServers) -> Self {
        Self {
            internal_ip,
            stun_servers,
        }
    }

    /// The network the host is on now; `None` with no IPv4 route, when nothing is reused.
    pub async fn current(stun_servers: &StunServers) -> Option<Self> {
        let internal_ip = async_ip::get_internal_ipv4().await?;
        Some(Self::new(internal_ip, stun_servers.clone()))
    }
}

struct Identified {
    network: NetworkKey,
    nat: NatType,
    at: Instant,
}

/// One kept identification.
pub struct NatCache {
    ttl: Duration,
    kept: Mutex<Option<Identified>>,
}

/// The host's.
pub static LOCAL_NAT: NatCache = NatCache::new(NAT_CACHE_TTL);

impl NatCache {
    pub const fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            kept: Mutex::new(None),
        }
    }

    /// The identification made on `network` within the TTL before `now`.
    pub fn get(&self, network: &NetworkKey, now: Instant) -> Option<NatType> {
        let kept = self
            .kept
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        kept.as_ref()
            .filter(|kept| &kept.network == network)
            .filter(|kept| now.saturating_duration_since(kept.at) < self.ttl)
            .map(|kept| kept.nat.clone())
    }

    pub fn put(&self, network: NetworkKey, nat: NatType, now: Instant) {
        *self
            .kept
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Identified {
            network,
            nat,
            at: now,
        });
    }

    pub fn invalidate(&self) {
        *self
            .kept
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }

    /// The kept identification for `network`, or `identify`'s answer, kept when it succeeded.
    pub async fn get_or_identify<E>(
        &self,
        network: Option<NetworkKey>,
        identify: impl std::future::Future<Output = Result<NatType, E>>,
    ) -> Result<NatType, E> {
        if let Some(nat) = network.as_ref().and_then(|n| self.get(n, Instant::now())) {
            log::trace!(target: "citadel", "[NAT] Reusing this network's identification");
            return Ok(nat);
        }
        let identified = identify.await;
        if let (Some(network), Ok(nat)) = (network, &identified) {
            self.put(network, nat.clone(), Instant::now());
        }
        identified
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nat_identification::{IpTranslation, PortTranslation};
    use citadel_io::tokio;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn servers() -> StunServers {
        "stun1.example:3478,stun2.example:3478,stun3.example:3478"
            .parse()
            .unwrap()
    }

    fn network(last: u8) -> Option<NetworkKey> {
        Some(NetworkKey::new(
            IpAddr::from([192, 168, 1, last]),
            servers(),
        ))
    }

    fn nat(delta: i32) -> NatType {
        NatType {
            ip_translation: IpTranslation::Identity,
            port_translation: PortTranslation::DeltaConstantOffset { delta },
            ..NatType::default()
        }
    }

    /// Identifies as `nat(delta)` (or fails), counting each identification.
    async fn identify(count: &AtomicUsize, delta: Option<i32>) -> Result<NatType, ()> {
        count.fetch_add(1, Ordering::SeqCst);
        delta.map(nat).ok_or(())
    }

    fn delta(nat: &NatType) -> String {
        format!("{:?}", nat.port_translation)
    }

    #[tokio::test]
    async fn one_network_is_identified_once() {
        let cache = NatCache::new(NAT_CACHE_TTL);
        let count = AtomicUsize::new(0);
        let first = cache
            .get_or_identify(network(2), identify(&count, Some(1)))
            .await;
        let second = cache
            .get_or_identify(network(2), identify(&count, Some(2)))
            .await;
        assert_eq!(
            count.load(Ordering::SeqCst),
            1,
            "identified twice on one network"
        );
        assert_eq!(delta(&first.unwrap()), delta(&second.unwrap()));
    }

    #[tokio::test]
    async fn a_new_network_is_identified_afresh() {
        let cache = NatCache::new(NAT_CACHE_TTL);
        let count = AtomicUsize::new(0);
        let _ = cache
            .get_or_identify(network(2), identify(&count, Some(1)))
            .await;
        let moved = cache
            .get_or_identify(network(3), identify(&count, Some(2)))
            .await;
        assert_eq!(count.load(Ordering::SeqCst), 2);
        assert_eq!(delta(&moved.unwrap()), delta(&nat(2)));
        let other_servers = NetworkKey::new(
            IpAddr::from([192, 168, 1, 3]),
            "stun4.example:3478,stun5.example:3478,stun6.example:3478"
                .parse()
                .unwrap(),
        );
        let _ = cache
            .get_or_identify(Some(other_servers), identify(&count, Some(3)))
            .await;
        assert_eq!(
            count.load(Ordering::SeqCst),
            3,
            "other STUN servers reused an answer"
        );
    }

    #[tokio::test]
    async fn an_old_identification_is_not_reused() {
        let cache = NatCache::new(NAT_CACHE_TTL);
        let then = Instant::now();
        cache.put(network(2).unwrap(), nat(1), then);
        assert!(cache
            .get(&network(2).unwrap(), then + NAT_CACHE_TTL / 2)
            .is_some());
        assert!(cache
            .get(&network(2).unwrap(), then + NAT_CACHE_TTL)
            .is_none());
    }

    #[tokio::test]
    async fn failures_and_unknown_networks_are_not_kept() {
        let cache = NatCache::new(NAT_CACHE_TTL);
        let count = AtomicUsize::new(0);
        assert!(cache
            .get_or_identify(network(2), identify(&count, None))
            .await
            .is_err());
        let _ = cache
            .get_or_identify(network(2), identify(&count, Some(1)))
            .await;
        assert_eq!(count.load(Ordering::SeqCst), 2, "a failure was kept");
        let _ = cache.get_or_identify(None, identify(&count, Some(1))).await;
        let _ = cache.get_or_identify(None, identify(&count, Some(1))).await;
        assert_eq!(count.load(Ordering::SeqCst), 4, "no route, yet reused");
    }

    #[tokio::test]
    async fn an_invalidated_identification_is_made_again() {
        let cache = NatCache::new(NAT_CACHE_TTL);
        let count = AtomicUsize::new(0);
        let _ = cache
            .get_or_identify(network(2), identify(&count, Some(1)))
            .await;
        cache.invalidate();
        let _ = cache
            .get_or_identify(network(2), identify(&count, Some(1)))
            .await;
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }
}
