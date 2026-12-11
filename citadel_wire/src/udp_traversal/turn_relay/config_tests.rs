use super::*;
use std::time::Duration;

fn url(s: &str) -> TurnUrl {
    s.parse().unwrap()
}

#[test]
fn parses_the_forms_cloudflare_returns() {
    assert_eq!(
        url("turn:turn.cloudflare.com:3478?transport=udp"),
        TurnUrl {
            host: "turn.cloudflare.com".into(),
            port: 3478,
            transport: TurnTransport::Udp
        }
    );
    assert_eq!(
        url("turn:turn.cloudflare.com:80?transport=tcp").transport,
        TurnTransport::Tcp
    );
    let tls = url("turns:turn.cloudflare.com:443?transport=tcp");
    assert_eq!((tls.port, tls.transport), (443, TurnTransport::Tls));
}

#[test]
fn rfc7065_scheme_ports_and_transports() {
    assert_eq!(url("turn:example.org").port, 3478);
    assert_eq!(url("turn:example.org").transport, TurnTransport::Udp);
    assert_eq!(url("turns:example.org").port, 5349);
    assert_eq!(url("turns:example.org").transport, TurnTransport::Tls);
    let v6 = url("turn:[2001:db8::1]:3479?transport=tcp");
    assert_eq!((v6.host.as_str(), v6.port), ("2001:db8::1", 3479));
}

/// A browser is handed the URL back, so what was parsed must print as the same server.
#[test]
fn a_parsed_url_prints_as_the_rfc7065_url_it_came_from() {
    for same in [
        "turn:turn.example.org:3478?transport=udp",
        "turn:turn.example.org:80?transport=tcp",
        "turns:turn.example.org:443?transport=tcp",
        "turn:[2001:db8::1]:3479?transport=tcp",
    ] {
        assert_eq!(url(same).to_string(), same);
    }
    assert_eq!(
        url("turns:turn.example.org").to_string(),
        "turns:turn.example.org:5349?transport=tcp"
    );
}

#[test]
fn rejects_malformed_urls() {
    for bad in [
        "stun:example.org",
        "turn:",
        "turn:example.org:notaport",
        "turn:example.org?transport=sctp",
        "turns:example.org?transport=udp",
        "turn:[::1",
    ] {
        assert!(bad.parse::<TurnUrl>().is_err(), "{bad} should not parse");
    }
}

#[test]
fn expired_credentials_are_not_usable_and_debug_redacts() {
    let now = SystemTime::now();
    let live = TurnServerCredential::new(
        "turn:a:1",
        "u",
        "secret-pass",
        Some(now + Duration::from_secs(60)),
    )
    .unwrap();
    let dead = TurnServerCredential::new("turn:b:1", "u", "p", Some(now - Duration::from_secs(1)))
        .unwrap();
    let forever = TurnServerCredential::new("turn:c:1", "u", "p", None).unwrap();
    let cfg = TurnRelayConfig::new(vec![live, dead, forever], TurnPolicy::Fallback);
    let hosts: Vec<_> = cfg
        .usable_servers(now)
        .map(|s| s.url.host.clone())
        .collect();
    assert_eq!(hosts, ["a", "c"]);
    assert!(!format!("{cfg:?}").contains("secret-pass"));
}
