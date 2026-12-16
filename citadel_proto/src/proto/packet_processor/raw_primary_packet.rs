//! # Raw Primary Packet Processor
//!
//! Low-level packet processing implementation for primary data packets in the
//! Citadel Protocol, handling raw packet operations and transformations.
//!
//! ## Features
//!
//! - **Packet Operations**:
//!   - Raw packet parsing
//!   - Header processing
//!   - Payload handling
//!   - Packet validation
//!
//! - **Data Management**:
//!   - Zero-copy processing
//!   - Buffer management
//!   - Memory safety
//!   - Efficient allocation
//!
//! - **Security**:
//!   - Header integrity
//!   - Payload verification
//!   - Length validation
//!   - Type checking
//!
//! ## Important Notes
//!
//! - Implements memory-safe operations
//! - Handles packet boundaries correctly
//! - Validates packet structure
//! - Ensures data integrity
//!
//! ## Related Components
//!
//! - [`primary_group_packet`]: Group packet processing
//! - [`peer_cmd_packet`]: Peer command packets
//! - [`file_packet`]: File transfer packets
//! - [`session_manager`]: Session management

use crate::proto::misc::platform_ops::PlatformOps;
use crate::proto::packet_processor::peer::peer_cmd_packet;
use bytes::BytesMut;
use citadel_crypt::ratchets::Ratchet;

use super::includes::*;
use crate::error::NetworkError;

/// For primary-port packet types. NOT for wave ports
#[cfg_attr(feature = "localhost-testing", tracing::instrument(
    level = "trace",
    target = "citadel",
    skip_all,
    ret,
    err,
    fields(session_cid=this_session_cid, is_server=session.is_server, packet_len=packet.len())
))]
pub async fn process_raw_packet<R: Ratchet, T: PlatformOps>(
    this_session_cid: Option<u64>,
    session: &CitadelSession<R, T>,
    remote_peer: SocketAddr,
    local_primary_port: u16,
    mut packet: BytesMut,
    group_turn: Option<crate::proto::group_lane::Turn>,
) -> Result<PrimaryProcessorResult, NetworkError> {
    // Every handler that awaits is boxed: inline, the largest of their states set the size of
    // this future, which each inbound frame allocates and moves (`session_inbound_frame`), though
    // most frames are group packets, handled without awaiting.
    //return_if_none!(header_obfuscator.on_packet_received(&mut packet));
    crate::proto::seal_identity::bind_to_session(session.is_server, this_session_cid, &mut packet);
    let packet = HdpPacket::new_recv(packet, remote_peer, local_primary_port);
    if packet.parse().is_none() {
        log::warn!(target: "citadel", "Unable to parse packet {:?} | Len: {}", packet.as_bytes(), packet.get_length());
        return Ok(PrimaryProcessorResult::Void);
    }

    log::trace!(target: "citadel", "RECV Raw packet: {:?}", packet.parse().map(|(header, _)| header));
    let (header, _payload) = return_if_none!(packet.parse(), "Unable to parse packet");

    let target_cid = header.target_cid.get();
    let mut endpoint_cid_info = None;
    // if proxying/p2p is involved, then the target_cid != 0
    let cmd_primary = header.cmd_primary;
    let cmd_aux = header.cmd_aux;
    let header_entropy_bank_vers = header.entropy_bank_version.get();

    if session.is_server
        && crate::proto::pq_sign_in::restrict::is_recovery(session)
        && !crate::proto::pq_sign_in::restrict::admits_packet(cmd_primary)
    {
        log::warn!(target: "citadel", "Dropping packet {cmd_primary} from a recovery session");
        return Ok(PrimaryProcessorResult::Void);
    }

    match check_proxy(
        this_session_cid,
        header.cmd_primary,
        header.cmd_aux,
        header.session_cid.get(),
        target_cid,
        session,
        &mut endpoint_cid_info,
        ReceivePortType::OrderedReliable,
        packet,
    ) {
        Some(packet) => match cmd_primary {
            packet_flags::cmd::primary::DO_REGISTER => {
                Box::pin(super::register_packet::process_register(
                    session,
                    packet,
                    remote_peer,
                ))
                .await
            }

            packet_flags::cmd::primary::DO_CONNECT => {
                Box::pin(super::connect_packet::process_connect(
                    session,
                    packet,
                    header_entropy_bank_vers,
                ))
                .await
            }

            packet_flags::cmd::primary::KEEP_ALIVE => {
                Box::pin(super::keep_alive_packet::process_keep_alive(
                    session,
                    packet,
                    header_entropy_bank_vers,
                ))
                .await
            }

            packet_flags::cmd::primary::GROUP_PACKET => {
                super::primary_group_packet::process_primary_packet(
                    session,
                    cmd_aux,
                    packet,
                    endpoint_cid_info,
                )
            }

            packet_flags::cmd::primary::DO_DISCONNECT => {
                Box::pin(super::disconnect_packet::process_disconnect(
                    session,
                    packet,
                    header_entropy_bank_vers,
                ))
                .await
            }

            packet_flags::cmd::primary::DO_DEREGISTER => {
                Box::pin(super::deregister_packet::process_deregister(
                    session,
                    packet,
                    header_entropy_bank_vers,
                ))
                .await
            }

            packet_flags::cmd::primary::DO_PRE_CONNECT => {
                Box::pin(super::preconnect_packet::process_preconnect(
                    session,
                    packet,
                    header_entropy_bank_vers,
                ))
                .await
            }

            packet_flags::cmd::primary::PEER_CMD => {
                Box::pin(peer_cmd_packet::process_peer_cmd(
                    session,
                    cmd_aux,
                    packet,
                    header_entropy_bank_vers,
                    endpoint_cid_info,
                    group_turn,
                ))
                .await
            }

            packet_flags::cmd::primary::FILE => {
                super::file_packet::process_file_packet(session, packet, endpoint_cid_info)
            }

            packet_flags::cmd::primary::HOLE_PUNCH => super::hole_punch::process_hole_punch(
                session,
                packet,
                header_entropy_bank_vers,
                endpoint_cid_info,
            ),

            _ => {
                warn!(target: "citadel", "The primary port received an invalid packet command. Dropping");
                Ok(PrimaryProcessorResult::Void)
            }
        },

        None => Ok(PrimaryProcessorResult::Void),
    }
}

#[derive(Copy, Clone, Debug)]
pub(crate) enum ReceivePortType {
    OrderedReliable,
    UnorderedUnreliable,
}

/// Checks if the packet should be proxied or not.
///
/// If the packet should be proxied, it will be sent to the target CID and the function will return `None`.
/// If the packet should not be proxied, it will be returned as is.
///
/// # Parameters
///
/// - `this_session_cid`: The implicated CID of the current session.
/// - `cmd_primary`: The primary command of the packet.
/// - `cmd_aux`: The auxiliary command of the packet.
/// - `header_session_cid`: The session CID of the packet.
/// - `target_cid`: The target CID of the packet.
/// - `session`: The current session.
/// - `endpoint_cid_info`: The endpoint CID information.
/// - `recv_port_type`: The type of the receive port.
/// - `packet`: The packet to be checked.
///
/// # Returns
///
/// - `Some(packet)`: The packet if it should not be proxied.
/// - `None`: If the packet should be proxied.
#[allow(clippy::too_many_arguments)]
#[inline]
pub(crate) fn check_proxy<R: Ratchet, T: PlatformOps>(
    this_session_cid: Option<u64>,
    cmd_primary: u8,
    cmd_aux: u8,
    header_session_cid: u64,
    target_cid: u64,
    session: &CitadelSession<R, T>,
    endpoint_cid_info: &mut Option<(u64, u64)>,
    recv_port_type: ReceivePortType,
    packet: HdpPacket,
) -> Option<HdpPacket> {
    if target_cid != 0 {
        // since target cid is not zero, there are two possibilities:
        // either [A] we are at the hLAN server, in which case the this_session_cid != target_cid
        // or, [B] we are at the destination, in which case session_cid == target_cid. If this is true, do normal processing
        // NOTE: When proxying DO NOT change the original implicated_CID in the header.
        // [*] in the case of proxying, it should only be done after a connection is well established
        // This would imply that the implicated cid is established in the HdpSession. As such, if the implicated CID is None,
        // then simply let normal logic below continue
        if let Some(this_session_cid) = this_session_cid {
            // this implies there is at least a connection between hLAN client and hLAN server, but we don't know which is which
            if this_session_cid != target_cid {
                if !session.is_server {
                    log::warn!(target: "citadel", "Dropping a {cmd_primary}:{cmd_aux} packet for {target_cid}: a client relays nothing");
                    return None;
                }
                log::trace!(target: "citadel", "Proxying {cmd_primary}:{cmd_aux} packet from {this_session_cid} to {target_cid}");
                // Proxy will only occur if there exists a virtual connection, in which case, we get the TcpSender (since these are primary packets)

                // Everything this block touches is interior-mutable (the expiry stamp, the vconn's
                // delivery stamp, the senders), so a read guard suffices: relayed packets of one
                // session no longer serialise on its exclusive lock, nor block its C2S traffic.
                let state_container = inner_state!(session.state_container);
                state_container.meta_expiry_state.on_event_confirmation();

                let vconn = state_container.active_virtual_connections.get(&target_cid);
                if let Some((peer_vconn, (udp_sender, tcp_sender))) =
                    vconn.and_then(|vconn| Some((vconn, vconn.relay_route()?)))
                {
                    // Ensure that any p2p conn proxied packets (i.e., TURNed packets) can continue to traverse until any full disconnections occur
                    peer_vconn
                        .last_delivered_message_timestamp
                        .set(Some(Instant::now()));
                    // into_packet is a cheap operation the freezes the internal packet; we attain zero-copy when proxying here
                    match recv_port_type {
                        ReceivePortType::OrderedReliable => {
                            #[cfg(all(
                                feature = "localhost-testing",
                                feature = "localhost-testing-assert-no-proxy"
                            ))]
                            {
                                if cmd_primary == packet_flags::cmd::primary::GROUP_PACKET
                                    && cmd_aux == packet_flags::cmd::aux::group::GROUP_HEADER
                                {
                                    panic!("Did not expect packet to be proxied via feature flag | local is server: {}", session.is_server);
                                }
                            }

                            // A file's payload waits behind the messages and acknowledgements
                            // relayed beside it, as it does at its sender.
                            let relayed = if cmd_primary == packet_flags::cmd::primary::GROUP_PACKET
                                && cmd_aux == packet_flags::cmd::aux::group::GROUP_PAYLOAD
                            {
                                tcp_sender.relay_file_payload(packet.into_packet())
                            } else {
                                tcp_sender.unbounded_send(packet.into_packet())
                            };
                            if let Err(_err) = relayed {
                                log::warn!(target: "citadel", "Proxy TrySendError to {target_cid}");
                            }
                        }

                        ReceivePortType::UnorderedUnreliable => {
                            if let Some(udp_sender) = udp_sender.as_ref() {
                                if let Err(_err) = udp_sender.unbounded_send(packet.into_packet()) {
                                    log::error!(target: "citadel", "Proxy TrySendError to {target_cid}");
                                }
                            } else {
                                log::error!(target: "citadel", "UDP sender not yet loaded (proxy)");
                            }
                        }
                    }
                } else {
                    log::warn!(target: "citadel", "Unable to proxy; virtual connection to {target_cid} is not alive");
                }

                return None;
            } else {
                // since session_cid == target_cid, and target_cid != 0, we are at the destination
                // and need to use the endpoint crypto in order to process the packets
                *endpoint_cid_info = Some((header_session_cid, target_cid))
            }
        }
    }

    Some(packet)
}
