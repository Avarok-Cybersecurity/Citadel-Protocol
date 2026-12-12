use std::time::{Duration, SystemTime};

use citadel_wire::udp_traversal::turn_relay::{TurnPolicy, TurnRelayConfig, TurnServerCredential};

use super::super::p2p_plan::plan_p2p;
use super::*;

const URLS: [&str; 3] = [
    "turn:relay.example.net:3478?transport=udp",
    "turn:relay.example.net:3478?transport=tcp",
    "turns:relay.example.net:443?transport=tcp",
];

fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_000)
}

fn config(policy: TurnPolicy, expires_in: i64) -> TurnRelayConfig {
    let expires = SystemTime::UNIX_EPOCH + Duration::from_secs((1_000 + expires_in) as u64);
    let servers = URLS.map(|url| TurnServerCredential::new(url, "u", "p", Some(expires)).unwrap());
    TurnRelayConfig::new(servers.to_vec(), policy)
}

/// What a relay-only person was promised: no direct step, whatever else is configured.
#[test]
fn relay_only_offers_the_relays_and_forbids_a_direct_path() {
    let plan = plan_p2p(false, Some(config(TurnPolicy::RelayOnly, 60)));
    let ice = ice_plan(&plan, now()).expect("usable relays");
    assert!(ice.relay_only);
    let urls: Vec<_> = ice.relays.iter().map(|r| r.url.to_string()).collect();
    assert_eq!(urls, URLS);
}

#[test]
fn relay_only_without_a_usable_relay_is_refused_not_made_direct() {
    let expired = plan_p2p(false, Some(config(TurnPolicy::RelayOnly, -1)));
    assert!(ice_plan(&expired, now()).is_none());
    let none = plan_p2p(
        false,
        Some(TurnRelayConfig::new(vec![], TurnPolicy::RelayOnly)),
    );
    assert!(ice_plan(&none, now()).is_none());
}

#[test]
fn fallback_offers_the_relays_beside_the_direct_path() {
    let plan = plan_p2p(false, Some(config(TurnPolicy::Fallback, 60)));
    let ice = ice_plan(&plan, now()).expect("a direct path may be tried");
    assert!(!ice.relay_only);
    assert_eq!(ice.relays.len(), URLS.len());
}

#[test]
fn without_relays_the_direct_path_is_still_tried() {
    for turn in [None, Some(config(TurnPolicy::Fallback, -1))] {
        let ice = ice_plan(&plan_p2p(false, turn), now()).expect("a direct path may be tried");
        assert!(!ice.relay_only);
        assert!(ice.relays.is_empty());
    }
}
