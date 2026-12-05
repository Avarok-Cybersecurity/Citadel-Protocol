//! Post-handshake registration of WASM WebRTC DataChannels with the session. Split out of
//! `wasm_p2p.rs` (exact piecewise copy) to respect the file-size limit.
#![allow(unsafe_code)]

use super::wasm_direct_probe::{promote_when_proven, ProbedRoute};
use super::wasm_p2p_signaling::EstablishedChannels;
use super::wasm_stream::WasmDataChannelStream;
use crate::proto::peer::direct_probe_link::DirectProbeLink;
use crate::proto::peer::p2p_outcome::StageFailure;

/// Start the established DataChannel's pump as a candidate route, and make it the connection's
/// route once a sealed probe has gone over it and back (`wasm_direct_probe`); until then, and if
/// it never does, traffic stays on the relay. When the unordered channel also opened, it joins
/// the UDP subsystem after promotion, exactly as the native path does after a hole punch.
#[allow(clippy::too_many_arguments)]
pub(super) async fn on_datachannel_established<
    R: citadel_crypt::ratchets::Ratchet,
    T: super::platform_ops::PlatformOps,
>(
    session: crate::proto::session::CitadelSession<R, T>,
    channels: EstablishedChannels,
    peer_cid: u64,
    ticket: crate::proto::remote::Ticket,
    is_initiator: bool,
    session_security_settings: citadel_types::proto::SessionSecuritySettings,
    policy: crate::proto::peer::direct_probe::DirectPathPolicy,
) -> Result<(), StageFailure> {
    let EstablishedChannels {
        reliable,
        unreliable: udp_channel,
    } = channels;
    let stream = super::wasm_stream::WasmStream::DataChannel(WasmDataChannelStream::new(reliable));
    let (sink, source) = super::safe_split_stream(stream);
    let (p2p_tx, p2p_rx) = crate::proto::outbound_sender::unbounded();
    let p2p_tx = crate::proto::outbound_sender::OutboundPrimaryStreamSender::from(p2p_tx);
    let p2p_rx = crate::proto::outbound_sender::OutboundPrimaryStreamReceiver::from(p2p_rx);

    let route_id = crate::proto::peer::p2p_conn_handler::next_route_id();
    // Dropping the remote (an abandoned candidate, or a demoted route) stops the pump.
    let (stop_tx, stop_rx) = citadel_io::tokio::sync::oneshot::channel::<()>();
    let direct_p2p_remote = crate::proto::peer::p2p_conn_handler::DirectP2PRemote {
        stopper: Some(stop_tx),
        p2p_primary_stream: p2p_tx.clone(),
        from_listener: !is_initiator,
        route_id,
    };
    let session_cid_val = session.session_cid.get().unwrap_or(0);
    let (answers_tx, answers) = citadel_io::tokio::sync::mpsc::unbounded_channel();

    let p2p_connection_id = {
        let mut state = inner_mut_state!(session.state_container);
        let vconn = state
            .active_virtual_connections
            .get_mut(&peer_cid)
            .ok_or(StageFailure::SessionGone)?;
        let p2p_connection_id = vconn.p2p_connection_id;
        let endpoint = vconn
            .endpoint_container
            .as_mut()
            .ok_or(StageFailure::SessionGone)?;
        endpoint.direct_probe = Some(DirectProbeLink {
            route_id,
            stream: p2p_tx.clone(),
            answers: answers_tx,
            security_level: session_security_settings.security_level,
        });
        p2p_connection_id
    };

    let header_obfuscator = crate::proto::packet::HeaderObfuscator::new(
        !is_initiator,
        session_security_settings.header_obfuscator_settings,
    );
    let p2p_handle = crate::proto::peer::p2p_conn_handler::P2PInboundHandle::new(
        std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
        0,
        session.session_cid.clone(),
        session.kernel_tx.clone(),
        p2p_tx,
        peer_cid,
        p2p_connection_id,
    );
    // The DataChannel is this connection's direct path (whatever the browser's ICE agent chose).
    let connection_bytes = inner_state!(session.state_container)
        .active_virtual_connections
        .get(&peer_cid)
        .and_then(|vconn| vconn.endpoint_container.as_ref())
        .map(|endpoint| endpoint.p2p_path.byte_counters().clone());
    let meter = crate::proto::traffic::meter::StreamMeter::Route(
        crate::proto::traffic::meter::RouteMeter::new(
            connection_bytes.unwrap_or_default(),
            session.session_manager.traffic(),
            crate::proto::peer::p2p_path::P2pRoute::Direct,
        ),
    );
    let writer = crate::proto::session::CitadelSession::<R, T>::outbound_stream(
        p2p_rx,
        sink,
        header_obfuscator.clone(),
        meter.clone(),
    );
    let reader = crate::proto::session::CitadelSession::execute_inbound_stream(
        source,
        session.clone(),
        Some(p2p_handle),
        header_obfuscator,
        meter,
        None,
    );

    let sess = session.clone();
    let (ended_tx, ended) = citadel_io::tokio::sync::oneshot::channel();
    spawn!(async move {
        let res = citadel_io::tokio::select! {
            r0 = writer => r0,
            r1 = reader => r1,
            _ = stop_rx => Ok(()),
        };
        if let Err(err) = &res {
            log::error!(target: "citadel", "[WebRTC P2P] stream ending: {err}");
        }
        let _ = ended_tx.send(());
        let mut state = inner_mut_state!(sess.state_container);
        if let Some(endpoint) = state
            .active_virtual_connections
            .get_mut(&peer_cid)
            .and_then(|vconn| vconn.endpoint_container.as_mut())
        {
            if endpoint
                .direct_probe
                .as_ref()
                .is_some_and(|link| link.route_id == route_id)
            {
                endpoint.direct_probe = None;
            }
        }
        // A live connection outlives its DataChannel: it falls back to the server relay.
        if state.fall_back_to_server_relay(peer_cid, route_id)
            != crate::proto::state_container::RouteEnd::ConnectionClosed
        {
            return;
        }
        let _ = state.end_virtual_connection(peer_cid);
    });

    let route = ProbedRoute {
        peer_cid,
        route_id,
        answers,
        ended,
    };
    promote_when_proven(&session, direct_p2p_remote, route, policy).await?;

    if let Some(udp_channel) = udp_channel {
        use super::udp_internal_interface::{UdpSplittableTypes, WebRtcDataChannelConnector};
        use citadel_wire::udp_traversal::hole_punched_socket::TargettedSocketAddr;
        let sentinel = std::net::SocketAddr::from(([0, 0, 0, 0], 0));
        let peer_addr = TargettedSocketAddr::new_invariant(sentinel);
        let conn = UdpSplittableTypes::WebRtc(WebRtcDataChannelConnector::new(
            udp_channel,
            sentinel,
            peer_addr,
        ));
        let v_target = crate::proto::state_container::VirtualConnectionType::LocalGroupPeer {
            session_cid: session_cid_val,
            peer_cid,
        };
        T::spawn_udp_socket_loader(session.clone(), v_target, conn, peer_addr, ticket, None);
    }

    Ok(())
}
