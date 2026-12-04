//! Native client connect logic and P2P connection helpers.
//!
//! Extracted from `CitadelNode` to satisfy SBIO — all socket creation,
//! protocol negotiation, and QUIC connection logic lives here.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use citadel_io::tokio::io::AsyncRead;
use citadel_io::{CertVerification, ProtocolUpgrade, ServerMode};
use citadel_wire::exports::tokio_rustls::rustls::{pki_types, ClientConfig};
use citadel_wire::quic::{
    PathLiveness, QuicClient, QuicEndpointConnector, QuicServer, SELF_SIGNED_DOMAIN,
};
use citadel_wire::tls::client_config_to_tls_connector;

use crate::constants::TCP_CONN_TIMEOUT;
use crate::proto::misc::native_config::NativeP2PConfig;
use crate::proto::misc::native_io::NativeIO;
use crate::proto::misc::native_upgrade::{QuicRedirectSignal, TcpToQuicUpgrade};
use crate::proto::misc::net::{FirstPacket, GenericNetworkListener, GenericNetworkStream};
use crate::proto::node::TlsDomain;
use crate::proto::packet_processor::includes::Duration;
use crate::proto::peer::p2p_conn_handler::generic_error;

/// Connect to a Citadel server, performing protocol negotiation.
///
/// 1. Creates a TCP connection to `remote`
/// 2. Reads the server's [`FirstPacket`] to discover the transport mode
/// 3. Upgrades to TLS or QUIC as directed by the server, as far as `verification` allows
pub async fn c2s_connect(
    timeout: Option<Duration>,
    remote: SocketAddr,
    default_client_config: &super::native_io::NativeClientConfig,
    verification: CertVerification,
) -> io::Result<GenericNetworkStream> {
    default_client_config.admits(verification)?;
    log::trace!(target: "citadel", "C2S connect defaults to {remote:?}");
    let mut stream =
        citadel_wire::socket_helpers::get_tcp_stream(remote, timeout.unwrap_or(TCP_CONN_TIMEOUT))
            .await
            .map_err(|e| super::io_error_from_anyhow(e, io::ErrorKind::ConnectionRefused))?;
    let bind_addr = stream.local_addr()?;
    log::trace!(target: "citadel", "C2S Bind addr: {bind_addr:?}");
    let first_packet = read_first_packet(&mut stream, timeout).await?;

    match first_packet {
        FirstPacket::OrderedReliable { external_addr } => {
            log::trace!(target: "citadel", "Host claims OrderedReliable (TCP) DEFAULT CONNECTION. External ADDR: {external_addr:?}");
            // The offer is unauthenticated: a connection that requires a verified certificate
            // cannot take plain TCP, whoever offers it.
            if verification.is_required() {
                return Err(plaintext_refused());
            }
            Ok(GenericNetworkStream::OrderedReliable(stream))
        }

        FirstPacket::OrderedReliableSecure {
            domain,
            external_addr,
            is_self_signed,
        } => {
            log::trace!(target: "citadel", "Host claims OrderedReliableSecure (TLS) CONNECTION (domain: {:?}) | External ADDR: {:?} | self-signed? {}", domain, external_addr, is_self_signed);

            // Only fall back to the accept-any-cert connector when the server advertises self-signed
            // AND this connection permits it. Otherwise an active attacker could flip
            // `is_self_signed` to force the insecure path even against a CA-backed server.
            let connector = if is_self_signed && !verification.is_required() {
                citadel_wire::tls::create_client_dangerous_config()
            } else {
                client_config_to_tls_connector(default_client_config.config.clone())
            };

            let server_name = pki_types::ServerName::try_from(
                domain
                    .clone()
                    .unwrap_or_else(|| SELF_SIGNED_DOMAIN.to_string()),
            )
            .map_err(|err| generic_error(err.to_string()))?;
            // Bounded like the TCP connect and the first packet: a server that stops answering
            // mid-handshake fails this connect instead of holding it open.
            let stream = citadel_io::time::timeout(
                timeout.unwrap_or(TCP_CONN_TIMEOUT),
                connector.connect(server_name, stream),
            )
            .await
            .map_err(|err| io::Error::new(io::ErrorKind::TimedOut, err.to_string()))?
            .map_err(|err| io::Error::new(io::ErrorKind::ConnectionRefused, err))?;
            Ok(GenericNetworkStream::OrderedReliableSecure(Box::new(
                stream.into(),
            )))
        }

        FirstPacket::P2P {
            domain,
            external_addr,
            is_self_signed,
        } => {
            log::trace!(target: "citadel", "Host claims P2P (QUIC) CONNECTION (domain: {:?}) | External ADDR: {:?} | self-signed: {}", domain, external_addr, is_self_signed);
            let signal = QuicRedirectSignal {
                domain,
                external_addr,
                is_self_signed,
            };
            <TcpToQuicUpgrade as ProtocolUpgrade<NativeIO>>::connect_target(
                signal,
                bind_addr,
                remote,
                default_client_config,
                verification,
            )
            .await
        }
    }
}

/// The refusal a connection that requires a verified certificate gives a server offering no TLS.
pub(crate) fn plaintext_refused() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        citadel_io::error!(citadel_io::ErrorCode::PlaintextOfferRefused).into_string(),
    )
}

/// Read the server's first-packet protocol signal.
async fn read_first_packet<Read: AsyncRead + Unpin>(
    stream: Read,
    timeout: Option<Duration>,
) -> io::Result<FirstPacket> {
    let (_stream, ret) = citadel_io::time::timeout(
        timeout.unwrap_or(TCP_CONN_TIMEOUT),
        super::read_one_packet_as_framed(stream, super::MAX_FIRST_PACKET_LEN),
    )
    .await
    .map_err(|err| io::Error::new(io::ErrorKind::TimedOut, err.to_string()))?
    .map_err(|err| generic_error(err.into_string()))?;
    Ok(ret)
}

/// The kind of path a P2P QUIC connection runs over, and what tunes its transport.
#[derive(Copy, Clone, Debug)]
pub enum P2pQuicPath {
    /// Hole-punched UDP, held (and given up) by the node's direct-path policy.
    Direct(PathLiveness),
    /// Through a TURN relay.
    Relayed,
}

/// Connect to a QUIC peer using an existing endpoint.
///
/// Shared helper used by both the C2S connect path (via
/// [`TcpToQuicUpgrade`]) and the P2P hole-punch initiator path.
pub async fn quic_p2p_connect(
    quic_endpoint: citadel_wire::exports::Endpoint,
    timeout: Option<Duration>,
    domain: TlsDomain,
    remote: SocketAddr,
    secure_client_config: Arc<ClientConfig>,
    require_cert_verification: bool,
    path: P2pQuicPath,
) -> io::Result<GenericNetworkStream> {
    log::trace!(target: "citadel", "Connecting to QUIC node {remote:?} over {path:?} path");
    let cfg = if domain.is_some() {
        citadel_wire::quic::rustls_client_config_to_quinn_config(secure_client_config)?
    } else if require_cert_verification {
        // Strict client policy: a peer that supplies no domain would force the accept-any-cert QUIC
        // path. Refuse rather than silently downgrade to no verification.
        return Err(generic_error(
            "Certificate verification is required, but the peer advertised no domain (would force an insecure QUIC connection)",
        ));
    } else {
        citadel_wire::quic::insecure::configure_client()
    };

    let cfg = match path {
        P2pQuicPath::Direct(liveness) => citadel_wire::quic::direct_client_config(cfg, liveness),
        P2pQuicPath::Relayed => citadel_wire::quic::relayed_client_config(cfg),
    };
    log::trace!(target: "citadel", "Using cfg={cfg:?} to connect to {remote:?}");

    let (conn, sink, stream) = citadel_io::time::timeout(
        timeout.unwrap_or(TCP_CONN_TIMEOUT),
        quic_endpoint.connect_biconn_with(
            remote,
            domain.as_deref().unwrap_or(SELF_SIGNED_DOMAIN),
            Some(cfg),
        ),
    )
    .await?
    .map_err(generic_error)?;
    Ok(GenericNetworkStream::P2P(
        sink,
        stream,
        quic_endpoint,
        Some(conn),
        remote,
    ))
}

/// Create a QUIC listener from a hole-punched UDP socket (non-initiator), holding the path with
/// `liveness`.
pub fn p2p_listener_from_socket(
    socket: citadel_io::tokio::net::UdpSocket,
    liveness: PathLiveness,
    local_addr: SocketAddr,
) -> io::Result<(GenericNetworkListener, SocketAddr)> {
    let node = QuicServer::new_self_signed_direct(socket, liveness).map_err(generic_error)?;
    super::native_bind::create_listener(
        ServerMode::P2P(NativeP2PConfig::self_signed()),
        None,
        Some(node),
        local_addr,
    )
}

/// Connect to a peer via QUIC using a hole-punched UDP socket (initiator), holding the path with
/// `liveness`.
pub async fn p2p_connect_from_socket(
    socket: citadel_io::tokio::net::UdpSocket,
    remote_addr: SocketAddr,
    domain: TlsDomain,
    client_config: Arc<ClientConfig>,
    liveness: PathLiveness,
    timeout: Option<Duration>,
) -> io::Result<GenericNetworkStream> {
    let quic_endpoint =
        QuicClient::new_with_rustls_config(socket, client_config.clone()).map_err(generic_error)?;
    quic_p2p_connect(
        quic_endpoint.endpoint,
        timeout,
        domain,
        remote_addr,
        client_config,
        // P2P hole-punched peers use ephemeral self-signed certs (no CA exists for them); the
        // ratchet layer authenticates the peer, so cert verification is not applicable here.
        false,
        P2pQuicPath::Direct(liveness),
    )
    .await
}

/// Create a QUIC listener over a TURN allocation (the relay's allocating peer).
pub fn p2p_listener_from_relay(
    allocation: Arc<citadel_wire::udp_traversal::turn_relay::TurnAllocation>,
) -> io::Result<GenericNetworkListener> {
    let relayed_addr = allocation.relayed_addr();
    let socket =
        Arc::new(citadel_wire::udp_traversal::turn_relay::TurnRelaySocket::new(allocation));
    let node = QuicServer::new_self_signed_relayed(socket).map_err(generic_error)?;
    super::native_bind::create_listener(
        ServerMode::P2P(NativeP2PConfig::self_signed()),
        None,
        Some(node),
        relayed_addr,
    )
    .map(|(listener, _)| listener)
}

/// Connect to the allocating peer's TURN relayed address (the relay's dialing peer).
/// The dialing peer's side of a relayed path: a plain UDP socket, or its own TURN allocation
/// when it cannot send UDP (relay-to-relay).
pub enum RelayDialerSocket {
    Udp(citadel_io::tokio::net::UdpSocket),
    OwnRelay(Arc<citadel_wire::udp_traversal::turn_relay::TurnAllocation>),
}

pub async fn p2p_connect_relayed(
    socket: RelayDialerSocket,
    relayed_addr: SocketAddr,
    domain: TlsDomain,
    client_config: Arc<ClientConfig>,
    timeout: Option<Duration>,
) -> io::Result<GenericNetworkStream> {
    let quic_endpoint = match socket {
        RelayDialerSocket::Udp(socket) => {
            QuicClient::new_with_rustls_config(socket, client_config.clone())
        }
        RelayDialerSocket::OwnRelay(allocation) => QuicClient::new_relayed_over(
            Arc::new(citadel_wire::udp_traversal::turn_relay::TurnRelaySocket::new(allocation)),
            client_config.clone(),
        ),
    }
    .map_err(generic_error)?;
    quic_p2p_connect(
        quic_endpoint.endpoint,
        timeout,
        domain,
        relayed_addr,
        client_config,
        // Same as the hole-punched path: the peer's certificate is ephemeral and self-signed; the
        // ratchet layer authenticates the peer.
        false,
        P2pQuicPath::Relayed,
    )
    .await
}

#[cfg(test)]
#[path = "native_connect_tests.rs"]
mod tests;
