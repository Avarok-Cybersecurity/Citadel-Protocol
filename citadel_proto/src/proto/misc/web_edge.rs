//! The WebTransport edge (R6, S6): takes WebTransport sessions and relays each one's byte stream
//! to the WebSocket of the server it names, such as a tenant Durable Object, which has no QUIC
//! stack of its own.
//!
//! The edge holds no keys and parses nothing: what it relays is the Citadel session's ciphertext,
//! end to end between the client and the server. It sees what any WebSocket edge sees, which is
//! timing and sizes. It relays only the authorities `upstream` maps, so it is never an open
//! proxy, and it holds at most `max_sessions` at once.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use citadel_io::tokio::sync::{OwnedSemaphorePermit, Semaphore};
use citadel_io::{CertVerification, WebSocketEndpoint, WebTransportListen};
use wtransport::endpoint::endpoint_side::Server;
use wtransport::endpoint::IncomingSession;
use wtransport::stream::BiStream;
use wtransport::Endpoint;

use super::native_io::NativeClientConfig;
use super::native_webtransport::{server_endpoint, WebTransportByteStream};

type Upstream = dyn Fn(&str) -> Option<WebSocketEndpoint> + Send + Sync;

/// An edge's settings, every one explicit.
pub struct WebEdge {
    /// Where the edge takes WebTransport, with the certificate browsers verify for its hostnames.
    pub listen: WebTransportListen,
    /// The WebSocket URL of the server behind a session's authority (`host[:port]`), or `None`
    /// to refuse the session.
    pub upstream: Arc<Upstream>,
    /// The most sessions relayed at once; one more is refused (429) until one ends.
    pub max_sessions: usize,
    /// How the edge verifies the upstream's `wss://` certificate.
    pub upstream_client: NativeClientConfig,
    pub upstream_verification: CertVerification,
}

/// An edge bound to its UDP port.
pub struct BoundWebEdge {
    endpoint: Endpoint<Server>,
    settings: Arc<WebEdge>,
    sessions: Arc<Semaphore>,
}

impl WebEdge {
    pub fn bind(self) -> io::Result<BoundWebEdge> {
        let endpoint = server_endpoint(&self.listen)?;
        Ok(BoundWebEdge {
            endpoint,
            sessions: Arc::new(Semaphore::new(self.max_sessions)),
            settings: Arc::new(self),
        })
    }
}

impl BoundWebEdge {
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    /// Relays sessions until the task running this is dropped.
    pub async fn run(self) -> io::Result<()> {
        let local_addr = self.endpoint.local_addr()?;
        loop {
            let incoming = self.endpoint.accept().await;
            let settings = self.settings.clone();
            let sessions = self.sessions.clone();
            citadel_io::tokio::spawn(async move {
                let peer = incoming.remote_address();
                if let Err(err) = relay(incoming, &settings, sessions, local_addr).await {
                    log::debug!(target: "citadel", "edge session from {peer} ended: {err}");
                }
            });
        }
    }
}

async fn relay(
    incoming: IncomingSession,
    settings: &WebEdge,
    sessions: Arc<Semaphore>,
    local_addr: SocketAddr,
) -> io::Result<()> {
    let request = incoming.await.map_err(io::Error::other)?;
    let (upstream, _held) = match admit(settings, request.authority(), sessions) {
        Ok(admitted) => admitted,
        Err(refusal) => {
            match refusal.kind() {
                io::ErrorKind::PermissionDenied => request.not_found().await,
                _ => request.too_many_requests().await,
            }
            return Err(refusal);
        }
    };
    let connection = request.accept().await.map_err(io::Error::other)?;
    let (send, recv) = connection.accept_bi().await.map_err(io::Error::other)?;
    let mut client =
        WebTransportByteStream::new(BiStream::join((send, recv)), connection, None, local_addr);
    let mut server = super::native_ws_connect::c2s_connect_endpoint(
        None,
        &upstream,
        &settings.upstream_client,
        settings.upstream_verification,
    )
    .await?;
    citadel_io::tokio::io::copy_bidirectional(&mut client, &mut server)
        .await
        .map(|_| ())
}

/// Whether the edge relays a session for `authority`: to the upstream it maps, holding one of
/// the edge's sessions. Refused as `PermissionDenied` (answered 404) for an authority it does
/// not relay, and as `QuotaExceeded` (answered 429) when every session is in use.
pub(crate) fn admit(
    settings: &WebEdge,
    authority: &str,
    sessions: Arc<Semaphore>,
) -> io::Result<(WebSocketEndpoint, OwnedSemaphorePermit)> {
    let upstream = (settings.upstream)(authority).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{authority:?} is not relayed by this edge"),
        )
    })?;
    let permit = sessions.try_acquire_owned().map_err(|_| {
        io::Error::new(
            io::ErrorKind::QuotaExceeded,
            "the edge is at its session limit",
        )
    })?;
    Ok((upstream, permit))
}
