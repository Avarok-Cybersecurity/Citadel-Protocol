//! QUIC transport tuning, path kinds and self-signed configs (split from `quic.rs`).

use super::*;

/// only one side needs to set this transport config
/// See `load_hole_punch_friendly_quic_transport_config`.
const QUIC_DATAGRAM_RECV_BUFFER_BYTES: usize = 4 * 1024 * 1024;
/// Small: what waits here can no longer be overtaken or left out, so the rest waits where it can
/// (`udp_outbound_sender`, and the sender itself, which `OutboundUdpSender::room` paces).
const QUIC_DATAGRAM_SEND_BUFFER_BYTES: usize = 4 * 1024;

/// Initial QUIC MTU (UDP payload bytes) on a direct, hole-punched path.
pub const DIRECT_INITIAL_MTU: u16 = 1280;

/// QUIC MTU on a TURN-relayed path: the direct floor minus the ChannelData header the relay leg
/// adds to every packet (RFC 8656 §12.4). Fixed — path-MTU discovery is off on relayed paths —
/// so quinn's `max_datagram_size`, and every datagram budget derived from it, accounts for TURN.
pub const RELAYED_QUIC_MTU: u16 =
    DIRECT_INITIAL_MTU - crate::udp_traversal::turn_relay::CHANNEL_DATA_HEADER_LEN as u16;

/// Which kind of path a QUIC endpoint runs over.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum QuicPath {
    /// Hole-punched (or otherwise direct) UDP.
    Direct,
    /// Through a TURN relay: fixed [`RELAYED_QUIC_MTU`], no path-MTU discovery.
    Relayed,
}

/// Returns `cfg` with the transport tuned for a relayed path. Both ends of a relayed connection
/// need it: packets in either direction cross the ChannelData leg.
pub fn relayed_client_config(mut cfg: ClientConfig) -> ClientConfig {
    load_hole_punch_friendly_quic_transport_config(
        Either::Right(&mut cfg),
        QuicPath::Relayed,
        None,
    );
    cfg
}

/// Returns `cfg` with the transport tuned for a direct P2P path held with `liveness`. The dialer
/// connects with its own config, so the listener's transport settings do not reach it.
pub fn direct_client_config(mut cfg: ClientConfig, liveness: PathLiveness) -> ClientConfig {
    load_hole_punch_friendly_quic_transport_config(
        Either::Right(&mut cfg),
        QuicPath::Direct,
        Some(liveness),
    );
    cfg
}

/// The keep-alive of a connection no direct-path policy governs (C2S, relayed).
const DEFAULT_KEEP_ALIVE: Duration = Duration::from_millis(8000);

pub(super) fn load_hole_punch_friendly_quic_transport_config<'a>(
    cfg: Either<&'a mut ServerConfig, &'a mut ClientConfig>,
    path: QuicPath,
    liveness: Option<PathLiveness>,
) {
    let mut transport_cfg = TransportConfig::default();
    match liveness {
        Some(liveness) => liveness.apply(&mut transport_cfg),
        None => {
            transport_cfg.keep_alive_interval(Some(DEFAULT_KEEP_ALIVE));
        }
    }
    transport_cfg.max_concurrent_uni_streams(0u8.into());

    // Throughput tuning for high bandwidth-delay-product (WAN) links. quinn's per-stream receive
    // window defaults to ~1.25 MB (sized for 100 Mbps × 100 ms), which caps single-stream throughput
    // once BDP exceeds that — the connection-level `receive_window` already defaults to VarInt::MAX,
    // so the per-stream window is the binding constraint. Raise it to 8 MiB and the send window to
    // 16 MiB to keep the pipe full. This only governs flow control on the established QUIC stream; it
    // does NOT touch keep-alive, migration, or the hole-punch consensus path.
    transport_cfg.stream_receive_window(VarInt::from_u32(8 * 1024 * 1024));
    transport_cfg.send_window(16 * 1024 * 1024);

    // Start MTU at 1280 (the IPv6 minimum link MTU) instead of quinn's conservative 1200 default.
    // 1280 is safe on essentially every path (any IPv6-capable link must carry it without
    // fragmentation), so we gain ~80 bytes of goodput per packet from the first datagram without
    // depending on PMTU discovery. PMTUD is left at its default; this only raises the floor, it does
    // not probe upward, so it cannot break the most restrictive hole-punched path.
    match path {
        QuicPath::Direct => {
            transport_cfg.initial_mtu(DIRECT_INITIAL_MTU);
        }
        QuicPath::Relayed => {
            transport_cfg.initial_mtu(RELAYED_QUIC_MTU);
            transport_cfg.mtu_discovery_config(None);
        }
    }

    // Unreliable-datagram buffers for the UDP subsystem (real-time media). The receive buffer holds ~3.5 s of 8 Mbps video at ~1.2 KB datagrams before the oldest are shed.
    transport_cfg.datagram_receive_buffer_size(Some(QUIC_DATAGRAM_RECV_BUFFER_BYTES));
    transport_cfg.datagram_send_buffer_size(QUIC_DATAGRAM_SEND_BUFFER_BYTES);

    match cfg {
        Either::Left(cfg) => {
            // enable migration on the server to allow NAT rebinding
            cfg.migration(true);
            cfg.transport_config(Arc::new(transport_cfg));
        }
        Either::Right(cfg) => {
            cfg.transport_config(Arc::new(transport_cfg));
        }
    }
}

pub const SELF_SIGNED_DOMAIN: &str = "localhost";

/// returns the (cert, priv_key) der bytes
///
/// domain is always SELF_SIGNED_DOMAIN (localhost)
pub fn generate_self_signed_cert() -> Result<(Vec<u8>, Vec<u8>), anyhow::Error> {
    let cert = rcgen::generate_simple_self_signed(vec![SELF_SIGNED_DOMAIN.into()])?;
    let cert_der = cert.cert.der().as_ref().to_vec();
    let priv_key_der = cert.signing_key.serialize_der();
    Ok((cert_der, priv_key_der))
}

pub(super) fn configure_server_self_signed() -> Result<(quinn::ServerConfig, Vec<u8>), anyhow::Error>
{
    let (cert_der, priv_key) = generate_self_signed_cert()?;
    let priv_key = crate::exports::PrivateKey::try_from(priv_key)
        .map_err(|err| anyhow::Error::msg(format!("Failed to create private key: {err}")))?;
    let cert_chain = vec![crate::exports::Certificate::from(cert_der.clone())];

    let server_config = secure::server_config(cert_chain, priv_key)?;

    Ok((server_config, cert_der))
}

pub fn rustls_client_config_to_quinn_config(
    cfg: Arc<rustls::ClientConfig>,
) -> std::io::Result<ClientConfig> {
    Ok(ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(cfg).map_err(std::io::Error::other)?,
    )))
}
