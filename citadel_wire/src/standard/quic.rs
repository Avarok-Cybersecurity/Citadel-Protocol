//! QUIC Protocol Implementation for Secure Connections
//!
//! This module provides a high-level interface for establishing QUIC (Quick UDP Internet
//! Connections) connections. It supports both client and server roles with configurable
//! security options and NAT traversal capabilities.
//!
//! # Features
//!
//! - Client and server QUIC endpoint creation
//! - Self-signed and PKCS#12 certificate support
//! - Configurable TLS security levels
//! - NAT traversal-friendly transport configuration
//! - Bidirectional stream support
//! - Custom certificate verification options
//! - Async/await support with Tokio runtime
//!
//! # Examples
//!
//! ```rust
//! use citadel_wire::quic::{QuicServer, QuicClient};
//! use citadel_io::tokio::net::UdpSocket;
//!
//! async fn setup_quic() -> Result<(), anyhow::Error> {
//!     // Create a self-signed server
//!     let socket = UdpSocket::bind("127.0.0.1:0").await?;
//!     let server = QuicServer::new_self_signed(socket)?;
//!     
//!     // Create a non-verifying client
//!     let socket = UdpSocket::bind("127.0.0.1:0").await?;
//!     let client = QuicClient::new_no_verify(socket)?;
//!     
//!     Ok(())
//! }
//! ```
//!
//! # Important Notes
//!
//! - QUIC requires UDP connectivity
//! - TLS 1.3 is mandatory for QUIC
//! - Certificate verification is configurable
//! - Self-signed certificates use 'localhost' domain
//! - Transport config optimized for NAT traversal
//!
//! # Related Components
//!
//! - [`crate::standard::nat_identification`] - NAT behavior analysis
//! - [`crate::standard::socket_helpers`] - UDP socket utilities
//! - [`crate::standard::tls`] - TLS configuration helpers
//! - [`crate::udp_traversal`] - UDP hole punching support
//!

use futures::Future;
use quinn::{
    Accept, AsyncUdpSocket, ClientConfig, Connection, Endpoint, EndpointConfig, Incoming,
    RecvStream, SendStream, ServerConfig, TokioRuntime, VarInt,
};

use crate::exports::{Certificate, PrivateKey};
use async_trait_with_sync::async_trait;
use citadel_io::tokio::net::UdpSocket;
use either::Either;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::TransportConfig;
use std::fmt::{Debug, Formatter};
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

pub use super::quic_liveness::PathLiveness;

/// Used in the protocol especially to receive bidirectional connections
pub struct QuicServer;

/// Used in the protocol to facilitate bidirectional connections
pub struct QuicClient;

pub struct QuicNode {
    pub endpoint: Endpoint,
    pub tls_domain_opt: Option<String>,
}

// Clippy 1.99's double_must_use fires on the #[must_use] async-trait 0.1.92 still puts on a
// provided (default-bodied) method's boxed future; the attribute is the macro's, not ours.
#[allow(clippy::double_must_use)]
#[async_trait]
pub trait QuicEndpointConnector {
    fn endpoint(&self) -> &Endpoint;

    async fn connect_biconn_with(
        &self,
        addr: SocketAddr,
        tls_domain: &str,
        cfg: Option<ClientConfig>,
    ) -> Result<(Connection, SendStream, RecvStream), anyhow::Error>
    where
        Self: Sized,
    {
        log::trace!(target: "citadel", "Connecting to {:?}={} | Custom Cfg? {}", tls_domain, addr, cfg.is_some());
        let connecting = if let Some(cfg) = cfg {
            self.endpoint().connect_with(cfg, addr, tls_domain)?
        } else {
            self.endpoint().connect(addr, tls_domain)?
        };

        let conn = connecting.await?;
        let (mut sink, stream) = conn.open_bi().await?;
        // must send some data before the adjacent node can receive a bidirectional connection
        sink.write(&[]).await?;

        Ok((conn, sink, stream))
    }

    /// Connects using the pre-stored ClientCfg
    async fn connect_biconn(
        &self,
        addr: SocketAddr,
        tls_domain: &str,
    ) -> Result<(Connection, SendStream, RecvStream), anyhow::Error>
    where
        Self: Sized,
    {
        self.connect_biconn_with(addr, tls_domain, None).await
    }
}

pub type QuicNextConnectionFuture<'a> = Pin<
    Box<
        dyn Future<Output = Result<(Connection, SendStream, RecvStream), anyhow::Error>>
            + Send
            + Sync
            + 'a,
    >,
>;

pub trait QuicEndpointListener {
    fn listener(&self) -> Accept<'_>;
    fn next_connection(&mut self) -> QuicNextConnectionFuture<'_>
    where
        Self: Sized + Send + Sync,
    {
        Box::pin(async move {
            let incoming = self
                .listener()
                .await
                .ok_or_else(|| anyhow::Error::msg(QUIC_LISTENER_DIED))?;
            accept_biconn(incoming, QUIC_ACCEPT_DEADLINE).await
        })
    }
}

/// How long one incoming connection may take over its handshake and its first bidirectional
/// stream together. A connecting client opens that stream immediately after the handshake
/// ([`QuicEndpointConnector::connect_biconn_with`]), so a live link needs a few round trips;
/// 15 s matches the deadline the protocol's TCP, TLS and WebSocket listeners give an inbound
/// handshake. Without it the accept would wait as long as the connection lives, and this
/// endpoint's own keep-alive keeps an idle connection alive indefinitely.
pub const QUIC_ACCEPT_DEADLINE: Duration = Duration::from_secs(15);

/// How many incoming connections a listener completes at once. Each one in progress is bounded
/// by [`QUIC_ACCEPT_DEADLINE`], so this caps the connection state held for handshakes in flight;
/// further connections wait in quinn's queue ([`QUIC_MAX_QUEUED_INCOMING`]) until a slot frees.
pub const QUIC_MAX_CONCURRENT_ACCEPTS: usize = 256;

/// How many incoming connections quinn queues before the listener takes them. Past this, quinn
/// refuses new handshakes outright rather than holding state for each.
pub const QUIC_MAX_QUEUED_INCOMING: usize = 1024;

/// Completes one incoming connection: the handshake, then the peer's first
/// bidirectional stream, both within `deadline`. A connection that misses the
/// deadline is dropped, which closes it. A failure here belongs to that
/// connection alone; the endpoint can keep accepting others.
pub async fn accept_biconn(
    incoming: Incoming,
    deadline: Duration,
) -> Result<(Connection, SendStream, RecvStream), anyhow::Error> {
    let remote = incoming.remote_address();
    let accept = async move {
        let conn = incoming.await?;
        let (sink, stream) = conn
            .accept_bi()
            .await
            .map_err(|err| anyhow::Error::msg(err.to_string()))?;
        Ok((conn, sink, stream))
    };

    citadel_io::time::timeout(deadline, accept)
        .await
        .unwrap_or_else(|_| {
            Err(anyhow::Error::msg(format!(
                "QUIC connection from {remote} did not open its first stream within {deadline:?}"
            )))
        })
}

pub const QUIC_LISTENER_DIED: &str = "No QUIC connections available";

impl QuicEndpointConnector for QuicNode {
    fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }
}

impl QuicEndpointConnector for Endpoint {
    fn endpoint(&self) -> &Endpoint {
        self
    }
}

impl QuicEndpointListener for QuicNode {
    fn listener(&self) -> Accept<'_> {
        self.endpoint.accept()
    }
}

impl Debug for QuicNode {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "QuicNode")
    }
}

#[path = "quic_certs.rs"]
mod certs;
#[path = "quic_nodes.rs"]
mod nodes;
#[path = "quic_transport.rs"]
mod transport;

pub use certs::{insecure, secure};
use transport::{configure_server_self_signed, load_hole_punch_friendly_quic_transport_config};
pub use transport::{
    direct_client_config, generate_self_signed_cert, relayed_client_config,
    rustls_client_config_to_quinn_config, QuicPath, DIRECT_INITIAL_MTU, RELAYED_QUIC_MTU,
    SELF_SIGNED_DOMAIN,
};

#[cfg(test)]
#[path = "quic_tests.rs"]
mod tests;
