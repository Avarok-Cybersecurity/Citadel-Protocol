//! A WebTransport server endpoint whose `accept` ends, rather than panics, when the endpoint has
//! closed.
//!
//! wtransport's own `Endpoint::accept` panics ("Endpoint cannot be closed") once its QUIC
//! endpoint has closed, and a closed endpoint is ordinary: a runtime shutting down drops the
//! endpoint's driver while a listener's accept loop can still be polled. Under a panic hook that
//! exits the process, as `citadel_logging::setup_log` installs, that panic ends the process. So
//! the QUIC endpoint is built here from wtransport's own server configuration, and each incoming
//! connection is handed to wtransport as a WebTransport session.

use std::future::{Future, IntoFuture};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use wtransport::endpoint::IncomingSessionFuture;

/// A bound WebTransport server endpoint.
pub(crate) struct ServerEndpoint {
    quic: quinn::Endpoint,
}

impl ServerEndpoint {
    /// Binds `config`'s QUIC transport and TLS on `addr`.
    pub(crate) fn bind(config: &wtransport::ServerConfig, addr: SocketAddr) -> io::Result<Self> {
        let socket = std::net::UdpSocket::bind(addr)?;
        let quic = quinn::Endpoint::new(
            config.quic_endpoint_config().clone(),
            Some(config.quic_config().clone()),
            socket,
            Arc::new(quinn::TokioRuntime),
        )?;
        Ok(Self::from_quic(quic))
    }

    pub(crate) fn from_quic(quic: quinn::Endpoint) -> Self {
        Self { quic }
    }

    /// The next session attempt, or `None` once the endpoint has closed.
    pub(crate) async fn accept(&self) -> Option<Incoming> {
        let incoming = self.quic.accept().await?;
        Some(Incoming {
            peer: incoming.remote_address(),
            session: IncomingSessionFuture::with_quic_incoming(incoming),
        })
    }

    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.quic.local_addr()
    }
}

/// A session attempt: awaiting it completes the QUIC and WebTransport handshakes.
pub(crate) struct Incoming {
    peer: SocketAddr,
    session: IncomingSessionFuture,
}

impl Incoming {
    pub(crate) fn remote_address(&self) -> SocketAddr {
        self.peer
    }
}

impl IntoFuture for Incoming {
    type IntoFuture = IncomingSessionFuture;
    type Output = <IncomingSessionFuture as Future>::Output;

    fn into_future(self) -> Self::IntoFuture {
        self.session
    }
}

/// The error an accept loop ends with when its endpoint has closed.
pub(crate) fn endpoint_closed() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        "the WebTransport endpoint closed",
    )
}
