//! P2P QUIC connection helpers: hole-punched and TURN-relayed paths (split from
//! `native_connect.rs`).

use super::*;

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
    crate::proto::misc::native_bind::create_listener(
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
    crate::proto::misc::native_bind::create_listener(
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
