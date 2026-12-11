//! `PlatformOps` implementation for `NativeIO`.
//!
//! Provides real NAT traversal, file I/O, and UDP session management
//! on native (non-WASM) targets. UDP socket loading is delegated to
//! [`udp_session_loader`](super::udp_session_loader).
#![allow(clippy::manual_async_fn)]

use std::net::SocketAddr;
use std::path::Path;

use citadel_crypt::ratchets::Ratchet;
use citadel_types::crypto::SecurityLevel;
use citadel_types::proto::{SessionSecuritySettings, UdpMode, VirtualObjectMetadata};
use citadel_wire::exports::Connection;
use citadel_wire::nat_identification::NatType;
use citadel_wire::udp_traversal::hole_punched_socket::TargettedSocketAddr;
use citadel_wire::udp_traversal::udp_hole_puncher::{
    EndpointHolePunchExt, PunchBudget, STANDALONE_ATTEMPT_TIMEOUT,
};
use citadel_wire::udp_traversal::webrtc_types::RtcRole;
use netbeam::sync::network_endpoint::NetworkEndpoint;
use netbeam::sync::RelativeNodeType;

use super::hole_punch_crypt::generate_hole_punch_crypt_container;
use super::native_io::NativeIO;
use super::platform_ops::PlatformOps;
use super::udp_internal_interface::{
    QuicUdpSocketConnector, RawUdpSocketConnector, UdpSplittableTypes,
};
use crate::error::NetworkError;
use crate::macros::ContextRequirements;
use crate::proto::misc::net::GenericNetworkStream;
use crate::proto::misc::ws_ping::WsPinger;
use crate::proto::peer::hole_punch_compat_sink_stream::ReliableOrderedCompatStream;
use crate::proto::peer::p2p_conn_handler;
use crate::proto::peer::p2p_outcome::AttemptReport;
use crate::proto::peer::p2p_plan::P2pPlan;
use crate::proto::peer::peer_crypt::PeerNatInfo;
use crate::proto::peer::peer_layer::PeerConnectionType;
use crate::proto::peer::webrtc_path::attempt::WebRtcAttempt;
use crate::proto::peer::webrtc_path::transports::PathTransport;
use crate::proto::remote::Ticket;
use crate::proto::session::CitadelSession;
use crate::proto::state_container::VirtualTargetType;
use citadel_io::{error, ErrorCode};

#[allow(private_interfaces)]
impl PlatformOps for NativeIO {
    fn identify_nat_type(
        stun_servers: citadel_wire::stun_servers::StunServers,
    ) -> impl std::future::Future<Output = std::io::Result<NatType>> + ContextRequirements {
        async move {
            // A node must start without a NAT observation. This node-wide value only gates
            // whether a direct path is attempted; each hole punch identifies afresh and, if
            // that fails, punches with local candidates under `NatType::unidentified`.
            Ok(NatType::identify(&stun_servers).await.unwrap_or_else(|err| {
                log::warn!(target: "citadel", "Unable to identify NAT type; attempting direct paths as if offline: {err}");
                NatType::offline()
            }))
        }
    }

    fn ws_pinger(stream: &GenericNetworkStream) -> Option<WsPinger> {
        match stream {
            GenericNetworkStream::WebSocket(ws) => Some(ws.pinger().clone()),
            _ => None,
        }
    }

    fn track_client_transport(
        stream: &Self::Stream,
        rebinder: &crate::proto::misc::local_rebind::LocalRebinder,
    ) {
        if let Some(endpoint) = stream.p2p_endpoint() {
            rebinder.track_quic_client(endpoint);
        }
    }

    fn quic_udp_channel(conn: Connection, local_addr: SocketAddr) -> Option<UdpSplittableTypes> {
        log::trace!(target: "citadel", "Will use QUIC UDP for UDP transmission");
        Some(UdpSplittableTypes::Quic(QuicUdpSocketConnector::new(
            conn, local_addr,
        )))
    }

    fn c2s_hole_punch<R: Ratchet>(
        stream: ReliableOrderedCompatStream<R>,
        ratchet: R,
        security_level: SecurityLevel,
        target_cid: u64,
        stun_servers: citadel_wire::stun_servers::StunServers,
        node_type: RelativeNodeType,
        wire: netbeam::sync::wire::WireRevision,
    ) -> impl std::future::Future<Output = Result<Option<UdpSplittableTypes>, NetworkError>>
           + ContextRequirements {
        async move {
            let endpoint = NetworkEndpoint::register(node_type, stream, wire)
                .await
                .map_err(|err| NetworkError::generic(err.to_string()))?;
            log::trace!(target: "citadel", "{node_type:?} created for C2S hole punch");

            let config = generate_hole_punch_crypt_container(ratchet, security_level, target_cid);

            // The pre-connect has no stage deadline of its own.
            let budget = PunchBudget::per_attempt(STANDALONE_ATTEMPT_TIMEOUT);
            match endpoint
                .begin_udp_hole_punch(config, stun_servers, budget)
                .await
            {
                Ok(socket) => {
                    log::trace!(target: "citadel", "{node_type:?} finished NAT traversal");
                    let send_addr = socket.addr.send_address;
                    Ok(Some(UdpSplittableTypes::Raw(RawUdpSocketConnector::new(
                        socket.into_socket(),
                        send_addr,
                    ))))
                }
                Err(err) => {
                    log::warn!(target: "citadel", "Hole punch attempt failed: {err}");
                    Ok(None)
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn p2p_hole_punch<R: Ratchet>(
        session: CitadelSession<R, Self>,
        peer_connection_type: PeerConnectionType,
        ticket: Ticket,
        peer_nat_info: PeerNatInfo,
        app: NetworkEndpoint,
        endpoint_ratchet: R,
        peer_cid: u64,
        sync_instant: citadel_io::time::Instant,
        node_type: RelativeNodeType,
        udp_mode: UdpMode,
        session_security_settings: SessionSecuritySettings,
        plan: P2pPlan,
        transport: PathTransport,
    ) -> impl std::future::Future<Output = AttemptReport> + ContextRequirements {
        async move {
            if plan.is_server_only() {
                return AttemptReport::nothing_attached(vec![]);
            }
            match transport {
                PathTransport::Quic => {}
                PathTransport::Nothing => return AttemptReport::nothing_attached(vec![]),
                PathTransport::WebRtc {
                    proof: peer_proof, ..
                } => {
                    let tls = session.client_config.config.clone();
                    let attempt = WebRtcAttempt {
                        session,
                        peer_connection_type,
                        ticket,
                        app,
                        peer_cid,
                        role: match node_type {
                            RelativeNodeType::Initiator => RtcRole::Initiator,
                            RelativeNodeType::Receiver => RtcRole::Responder,
                        },
                        udp_mode,
                        security: session_security_settings,
                        peer_proof,
                    };
                    return super::native_rtc::run(attempt, &plan, tls).await;
                }
            }
            let encrypted_config_container = generate_hole_punch_crypt_container(
                endpoint_ratchet,
                SecurityLevel::Standard,
                peer_cid,
            );
            let stun_servers = session.stun_servers.clone();
            let session_cid = session.session_cid.clone();
            let kernel_tx = session.kernel_tx.clone();
            let session_alive = session.alive_tracker();
            let client_config = session.client_config.clone();
            p2p_conn_handler::attempt_simultaneous_hole_punch(
                peer_connection_type,
                ticket,
                session,
                peer_nat_info,
                session_cid,
                kernel_tx,
                sync_instant,
                app,
                encrypted_config_container,
                stun_servers,
                client_config,
                udp_mode,
                session_security_settings,
                session_alive,
                plan.steps,
            )
            .await
        }
    }

    fn open_and_validate_for_transfer(
        source_path: &Path,
        expected_metadata: Option<&VirtualObjectMetadata>,
    ) -> Result<super::platform_ops::TransferMetadata, NetworkError> {
        use citadel_crypt::prelude::FixedSizedSource;

        let file = std::fs::File::open(source_path)
            .map_err(|err: std::io::Error| NetworkError::generic(err.to_string()))?;

        if let Some(virtual_object_metadata) = expected_metadata {
            let expected_min_length = virtual_object_metadata.plaintext_length;
            let file_length = file
                .length()
                .map_err(|err| NetworkError::generic(err.to_string()))?;
            if file_length < expected_min_length as u64 {
                log::warn!(target: "citadel", "The REVFS file cannot be pulled since it has not yet synchronized with the filesystem: Current file length: {file_length}, expected min length: {expected_min_length}");
                return Err(error!(ErrorCode::RevfsFileNotSynchronized));
            }
        }

        file.metadata()
            .map(Into::into)
            .map_err(|err| NetworkError::generic(err.to_string()))
    }

    fn spawn_udp_socket_loader<R: Ratchet>(
        session: CitadelSession<R, Self>,
        v_target: VirtualTargetType,
        udp_conn: UdpSplittableTypes,
        addr: TargettedSocketAddr,
        ticket: Ticket,
        tcp_conn_awaiter: Option<citadel_io::tokio::sync::oneshot::Receiver<()>>,
    ) {
        super::udp_session_loader::spawn(
            session,
            v_target,
            udp_conn,
            addr,
            ticket,
            tcp_conn_awaiter,
        );
    }
}
