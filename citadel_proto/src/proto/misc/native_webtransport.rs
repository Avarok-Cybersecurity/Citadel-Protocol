//! WebTransport for native servers and clients: one bidirectional stream of one WebTransport
//! session carries the C2S bytes a WebSocket carries, so the session above cannot tell them apart.
//!
//! A QUIC stream is already an ordered byte stream, so nothing is framed here. The TLS of the
//! QUIC handshake is the transport's wrapper, as the TLS of `wss://` is: the Citadel session's
//! own post-quantum handshake runs inside the stream and owns every security property.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use citadel_io::tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use std::sync::Arc;
use wtransport::endpoint::endpoint_side::Client;
use wtransport::stream::{BiStream, RecvStream, SendStream};
use wtransport::{Connection, Endpoint};

use super::accept_loop::within_handshake_deadline;
use super::native_wt_endpoint::{endpoint_closed, ServerEndpoint};
use super::net::{GenericNetworkListener, GenericNetworkStream};
use crate::proto::peer::p2p_conn_handler::generic_error;

/// One WebTransport session's bidirectional stream, as a byte stream.
pub struct WebTransportByteStream {
    stream: BiStream,
    // Held so the session lives as long as its stream: dropping it closes the connection.
    _connection: Connection,
    // A client owns its endpoint; dropping it would end the connection under the stream.
    _client_endpoint: Option<Endpoint<Client>>,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
}

impl WebTransportByteStream {
    pub(crate) fn new(
        stream: BiStream,
        connection: Connection,
        client_endpoint: Option<Endpoint<Client>>,
        local_addr: SocketAddr,
    ) -> Self {
        Self {
            stream,
            peer_addr: connection.remote_address(),
            _connection: connection,
            _client_endpoint: client_endpoint,
            local_addr,
        }
    }

    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.peer_addr)
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    /// The stream's two directions, each holding what keeps the session open (`citadel_stream`).
    pub(crate) fn into_halves(self) -> (RecvStream, SendStream, WebTransportHandles) {
        let (send, recv) = self.stream.split();
        let handles = Arc::new((self._connection, self._client_endpoint));
        (recv, send, handles)
    }
}

/// What a WebTransport stream's halves keep alive between them: the session, and a client's
/// endpoint.
pub(crate) type WebTransportHandles = Arc<(Connection, Option<Endpoint<Client>>)>;

impl AsyncRead for WebTransportByteStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for WebTransportByteStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl GenericNetworkListener {
    /// A listener that accepts WebTransport sessions on `addr` (UDP) and hands each session's
    /// first bidirectional stream on as `GenericNetworkStream::WebTransport`. Like the WebSocket
    /// listener it sends no `FirstPacket`: the session's CONNECT is the negotiation.
    pub fn new_webtransport(listen: citadel_io::WebTransportListen) -> io::Result<Self> {
        let endpoint = server_endpoint(&listen)?;
        let local_addr = endpoint.local_addr()?;
        let (send, recv) = citadel_io::tokio::sync::mpsc::channel(1024);

        let future = async move {
            while let Some(incoming) = endpoint.accept().await {
                let send = send.clone();
                // One task per session, so a slow handshake never holds up the next one.
                spawn!(async move {
                    let peer = incoming.remote_address();
                    match within_handshake_deadline(accept_session(incoming, local_addr)).await {
                        Ok(stream) => {
                            let accepted =
                                Ok((GenericNetworkStream::WebTransport(Box::new(stream)), peer));
                            if let Err(err) = send.send(accepted).await {
                                log::error!(target: "citadel", "Failed to hand on a WebTransport stream: {err}");
                            }
                        }
                        Err(err) => {
                            log::debug!(target: "citadel", "WebTransport session from {peer} failed: {err}");
                        }
                    }
                });
            }
            Err(endpoint_closed())
        };
        Ok(Self::from_parts(Box::pin(future), recv, local_addr))
    }
}

/// A server endpoint taking WebTransport sessions as `listen` says.
pub(crate) fn server_endpoint(
    listen: &citadel_io::WebTransportListen,
) -> io::Result<ServerEndpoint> {
    let config = wtransport::ServerConfig::builder()
        .with_bind_address(listen.addr)
        .with_identity(identity(listen)?)
        .keep_alive_interval(Some(listen.timings.keep_alive))
        .max_idle_timeout(Some(listen.timings.max_idle))
        .map_err(|err| generic_error(format!("WebTransport idle timeout: {err}")))?
        .build();
    ServerEndpoint::bind(&config, listen.addr)
}

fn identity(listen: &citadel_io::WebTransportListen) -> io::Result<wtransport::Identity> {
    let chain = listen
        .certificate_chain_der
        .iter()
        .map(|der| wtransport::tls::Certificate::from_der(der.clone()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| generic_error(format!("WebTransport certificate: {err}")))?;
    if chain.is_empty() {
        return Err(generic_error("a WebTransport listener needs a certificate"));
    }
    let key = wtransport::tls::PrivateKey::from_der_pkcs8(listen.private_key_pkcs8_der.clone());
    Ok(wtransport::Identity::new(
        wtransport::tls::CertificateChain::new(chain),
        key,
    ))
}

async fn accept_session(
    incoming: super::native_wt_endpoint::Incoming,
    local_addr: SocketAddr,
) -> io::Result<WebTransportByteStream> {
    let request = incoming.await.map_err(io::Error::other)?;
    log::trace!(target: "citadel", "WebTransport session for {}{}", request.authority(), request.path());
    let connection = request.accept().await.map_err(io::Error::other)?;
    let (send, recv) = connection.accept_bi().await.map_err(io::Error::other)?;
    Ok(WebTransportByteStream::new(
        BiStream::join((send, recv)),
        connection,
        None,
        local_addr,
    ))
}
