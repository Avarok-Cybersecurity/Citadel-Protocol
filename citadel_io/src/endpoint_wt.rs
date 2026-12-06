//! A WebTransport route to a Citadel server: an `https://` URL.
//!
//! WebTransport is a second route to a server a client already knows by its WebSocket URL, not
//! a second identity: the server stays keyed by its [`WebSocketEndpoint`](crate::WebSocketEndpoint)
//! everywhere, and this names only where its WebTransport listener (or the edge in front of it)
//! answers. WebTransport runs over QUIC with TLS 1.3 always, so there is no plaintext form.

use std::fmt;
use std::str::FromStr;

use url::Url;

use crate::endpoint::{parse_url, url_host};
use crate::NetworkError;

/// An `https://` URL where a Citadel server's WebTransport sessions are accepted.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct WebTransportEndpoint {
    url: Url,
}

impl WebTransportEndpoint {
    /// Parses and validates a WebTransport URL, refusing what [`WebSocketEndpoint`] refuses
    /// (credentials, fragments, no host) and any scheme but `https`.
    ///
    /// [`WebSocketEndpoint`]: crate::WebSocketEndpoint
    pub fn parse(input: &str) -> Result<Self, NetworkError> {
        parse_url(input, &["https"], "a WebTransport").map(|url| Self { url })
    }

    /// The host to dial and to present as TLS SNI, without IPv6 brackets.
    pub fn host(&self) -> String {
        url_host(&self.url)
    }

    /// The explicit port, or 443.
    pub fn port(&self) -> u16 {
        self.url
            .port_or_known_default()
            .expect("https has a known default port")
    }

    /// The URL as dialled.
    pub fn as_str(&self) -> &str {
        self.url.as_str()
    }
}

impl FromStr for WebTransportEndpoint {
    type Err = NetworkError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for WebTransportEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.url.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::WebTransportEndpoint;

    #[test]
    fn an_https_url_is_a_webtransport_route() {
        let ep = WebTransportEndpoint::parse("https://acme.wt.avarok.net/").unwrap();
        assert_eq!(ep.host(), "acme.wt.avarok.net");
        assert_eq!(ep.port(), 443);
        assert_eq!(ep.as_str(), "https://acme.wt.avarok.net/");

        let local = WebTransportEndpoint::parse("https://[::1]:4433/citadel").unwrap();
        assert_eq!((local.host().as_str(), local.port()), ("::1", 4433));
    }

    #[test]
    fn parses_from_a_str_and_displays_as_dialled() {
        let ep: WebTransportEndpoint = "https://acme.wt.avarok.net:4433/x".parse().unwrap();
        assert_eq!(ep.to_string(), "https://acme.wt.avarok.net:4433/x");
        assert!("wss://acme.work.avarok.net/"
            .parse::<WebTransportEndpoint>()
            .is_err());
    }

    #[test]
    fn refuses_what_is_not_a_webtransport_url() {
        for bad in [
            "http://acme.wt.avarok.net/",
            "wss://acme.work.avarok.net/",
            "ws://localhost:9000/",
            "acme.wt.avarok.net",
            "https://",
            "https://user:pw@acme.wt.avarok.net/",
            "https://acme.wt.avarok.net/#frag",
            "",
        ] {
            assert!(
                WebTransportEndpoint::parse(bad).is_err(),
                "{bad:?} must be refused"
            );
        }
    }
}
