//! WebRTC DataChannel P2P hole punch for WASM targets.
//!
//! Implements `PlatformOps::p2p_hole_punch` using WebRTC DataChannels
//! for browser-to-browser P2P connections. The signaling (SDP + ICE)
//! is relayed through the Citadel server via `PeerSignal::WebRtcSignaling`.
#![allow(unsafe_code)]

use super::wasm_io::WasmIO;
use super::wasm_rtc_end::HostedEnd;
use super::wasm_stream::SendFuture;

/// The browser's clock as the standard library's type, which credentials' expiries are in (the
/// standard library has no clock of its own here).
fn wall_clock() -> std::time::SystemTime {
    use citadel_io::time::{SystemTime, UNIX_EPOCH};
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the browser's clock reads after 1970");
    std::time::UNIX_EPOCH + since
}

// ── PlatformOps impl ────────────────────────────────────────────────

#[allow(private_interfaces)]
impl super::platform_ops::PlatformOps for WasmIO {
    /// A browser's transports belong to the browser, which follows address changes itself.
    fn track_client_transport(
        stream: &Self::Stream,
        rebinder: &crate::proto::misc::local_rebind::LocalRebinder,
    ) {
        let _ = (stream, rebinder);
    }

    #[allow(clippy::too_many_arguments)]
    fn p2p_hole_punch<R: citadel_crypt::ratchets::Ratchet>(
        session: crate::proto::session::CitadelSession<R, Self>,
        peer_connection_type: crate::proto::peer::peer_layer::PeerConnectionType,
        ticket: crate::proto::remote::Ticket,
        peer_nat_info: crate::proto::peer::peer_crypt::PeerNatInfo,
        app: netbeam::sync::network_endpoint::NetworkEndpoint,
        endpoint_ratchet: R,
        peer_cid: u64,
        sync_instant: citadel_io::time::Instant,
        node_type: netbeam::sync::RelativeNodeType,
        udp_mode: citadel_types::proto::UdpMode,
        session_security_settings: citadel_types::proto::SessionSecuritySettings,
        plan: crate::proto::peer::p2p_plan::P2pPlan,
        transport: crate::proto::peer::webrtc_path::transports::PathTransport,
    ) -> impl std::future::Future<Output = crate::proto::peer::p2p_outcome::AttemptReport>
           + crate::macros::ContextRequirements {
        use crate::proto::peer::p2p_outcome::AttemptReport;
        use crate::proto::peer::webrtc_path::attempt::WebRtcAttempt;
        use crate::proto::peer::webrtc_path::transports::PathTransport;
        use citadel_wire::udp_traversal::webrtc_types::RtcRole;
        use netbeam::sync::RelativeNodeType;

        SendFuture(async move {
            // ICE finds the path and rides its own signalling.
            let _ = (peer_nat_info, endpoint_ratchet, sync_instant);
            let PathTransport::WebRtc {
                proof: peer_proof, ..
            } = transport
            else {
                log::info!(target: "citadel", "Peer {peer_cid} opens no path a browser can; staying on the server relay");
                return AttemptReport::nothing_attached(vec![]);
            };
            // Who holds the RTCPeerConnection: this realm, a page reached from a Worker, or
            // nobody (the relay stays). The node's configuration says which.
            let host = session.client_config.rtc_host.clone();
            let servers = session.clone();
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
            attempt
                .run(&plan, wall_clock(), |spec, ice| async move {
                    HostedEnd::open(
                        host.as_ref(),
                        spec,
                        servers.p2p_ice_servers(&ice),
                        ice.relay_only,
                    )
                })
                .await
        })
    }

    fn spawn_udp_socket_loader<R: citadel_crypt::ratchets::Ratchet>(
        session: crate::proto::session::CitadelSession<R, Self>,
        v_target: crate::proto::state_container::VirtualTargetType,
        udp_conn: super::udp_internal_interface::UdpSplittableTypes,
        addr: citadel_wire::udp_traversal::hole_punched_socket::TargettedSocketAddr,
        ticket: crate::proto::remote::Ticket,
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

    fn setup_serverless_transport(
        stream: super::wasm_stream::WasmStream,
        is_server_role: bool,
        existing_client_config: Option<super::wasm_io::WasmClientConfig>,
    ) -> (
        Option<super::wasm_io::WasmListener>,
        Option<super::wasm_io::WasmClientConfig>,
        crate::prelude::NodeType,
    ) {
        if is_server_role {
            let (tx, rx) = citadel_io::tokio::sync::mpsc::unbounded_channel();
            let sentinel = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
            let _ = tx.send(Ok((stream, sentinel)));
            let listener =
                super::wasm_io::WasmListener::Rtc(super::wasm_io::WasmRtcListener { rx });
            (
                Some(listener),
                existing_client_config,
                crate::prelude::NodeType::Server(sentinel),
            )
        } else {
            let stream_holder = std::sync::Arc::new(std::sync::Mutex::new(Some(stream)));
            let cfg = super::wasm_io::WasmClientConfig {
                use_tls: false,
                endpoint: None,
                pre_built_stream: Some(stream_holder),
                // A serverless node was handed its one stream by the page that built it.
                rtc_host: std::sync::Arc::new(super::wasm_rtc_page::PageRtcHost),
                // A serverless node dials no server, so it has no routes.
                webtransport: None,
            };
            (None, Some(cfg), crate::prelude::NodeType::Peer)
        }
    }
}
