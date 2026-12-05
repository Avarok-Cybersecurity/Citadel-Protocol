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

#[path = "native_connect_p2p.rs"]
mod p2p;
pub use p2p::{
    p2p_connect_from_socket, p2p_connect_relayed, p2p_listener_from_relay,
    p2p_listener_from_socket, RelayDialerSocket,
};

#[cfg(test)]
#[path = "native_connect_tests.rs"]
mod tests;
