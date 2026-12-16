//! Peer Command Packet Processor for Citadel Protocol
//!
//! This module handles the processing of peer command packets in the Citadel Protocol
//! network. It manages peer-to-peer communication, signal routing, and secure key
//! exchange between peers through the HyperLAN server.
//!
//! # Features
//!
//! - Peer command processing
//! - Signal routing and forwarding
//! - Secure key exchange
//! - Group broadcast handling
//! - Session state management
//! - Ticket tracking
//! - Error propagation
//!
//! # Important Notes
//!
//! - Requires server mediation
//! - All packets must be authenticated
//! - Handles both client and server roles
//! - Manages peer session states
//! - Supports group operations
//! - Implements error handling
//!
//! # Related Components
//!
//! - `CitadelSession`: Session management
//! - `PeerSignal`: Signal processing
//! - `HyperNodePeerLayerInner`: Peer layer
//! - `StackedRatchet`: Cryptographic operations
//! - `StateContainer`: State management

use crate::proto::peer::kex_path::{self, KexPath};
use crate::proto::sealable::Sealable;
use crate::proto::session_map::{DeviceTarget, SessionKey};
use crate::proto::state_container::relay_route::route_end;
use std::sync::atomic::Ordering;

use crate::proto::misc::platform_ops::PlatformOps;
use crate::proto::peer::negotiation::displaced_accept;
use crate::proto::peer::negotiation::level_cap::{above_maximum_error, refuse_if_above_maximum};
use crate::proto::peer::negotiation::link_refusal::refuse_link;
use crate::proto::peer::negotiation::reason::reported_reason;
use crate::proto::peer::negotiation::refusal::{
    decline_dial, end_attempt_refused_by, held_dial_password, refuse_accept, refuse_stamp,
    take_attempt_stamped_below,
};
use citadel_crypt::endpoint_crypto_container::{EndpointRatchetConstructor, PeerSessionCrypto};
use citadel_crypt::prelude::ConstructorOpts;
use citadel_crypt::ratchets::Ratchet;
use citadel_crypt::toolset::Toolset;
use citadel_types::proto::{stronger_offer, UdpMode};
use citadel_user::serialization::SyncIO;
use netbeam::sync::RelativeNodeType;

use super::server::relay_consent::unconsented_relay;
use crate::error::NetworkError;
use crate::proto::link::p2p::launch::{launch_link, LaunchedPair};
use crate::proto::node_result::PeerEvent;
use crate::proto::outbound_sender::OutboundPrimaryStreamSender;
use crate::proto::packet_processor::includes::*;
use crate::proto::packet_processor::peer::{group_broadcast, send_dc_signal_peer};
use crate::proto::packet_processor::preconnect_packet::calculate_sync_time;
use crate::proto::packet_processor::primary_group_packet::{
    get_orientation_safe_ratchet, get_resp_target_cid,
};
use crate::proto::peer::hole_punch_compat_sink_stream::{
    CompatStreamKey, ReliableOrderedCompatStream,
};
use crate::proto::peer::kex_auth::{self, KexStage};
use crate::proto::peer::p2p_seal_binding::{exchange_psks, P2pSealContext};
use crate::proto::peer::peer_crypt::{KeyExchangeProcess, PeerNatInfo};
use crate::proto::peer::peer_layer::{
    Answer, CitadelNodePeerLayerInner, ClientConnectionType, Crossing, PeerConnectionType,
    PeerResponse, PeerSignal,
};
use crate::proto::peer::standing_requests;
use crate::proto::pq_sign_in;
use crate::proto::remote::Ticket;
use crate::proto::session_manager::CitadelSessionManager;
use crate::proto::state_container::relay_route::{
    admits_key_exchange, already_connected, end_refused_route,
};
use crate::proto::state_subcontainers::peer_kem_state_container::PeerKemStateContainer;
use crate::proto::version_gate::check_peer_protocol_version;
use citadel_io::tokio::sync::oneshot;

#[allow(unused_results)]
/// Insofar, there is no use of endpoint-to-endpoint encryption for PEER_CMD packets because they are mediated between the
/// HyperLAN client and the HyperLAN Server
#[cfg_attr(feature = "localhost-testing", tracing::instrument(
    level = "trace",
    target = "citadel",
    skip_all,
    ret,
    err,
    fields(is_server = session_orig.is_server, src = crate::proto::packet_processor::header_cids(&packet).0, target = crate::proto::packet_processor::header_cids(&packet).1
    )
))]
pub async fn process_peer_cmd<R: Ratchet, T: PlatformOps>(
    session_orig: &CitadelSession<R, T>,
    aux_cmd: u8,
    packet: HdpPacket,
    header_entropy_bank_version: u32,
    endpoint_cid_info: Option<(u64, u64)>,
    group_turn: Option<crate::proto::group_lane::Turn>,
) -> Result<PrimaryProcessorResult, NetworkError> {
    // ALL PEER_CMD packets require that the current session contain a CNAC (not anymore since switching to async)
    let session = session_orig.clone();
    let (header, payload, _peer_addr, _) = packet.decompose();

    let (session_cid, sess_ratchet, payload, security_level) = {
        // Some PEER_CMD packets get encrypted using the endpoint crypto

        log::trace!(target: "citadel", "RECV PEER CMD packet (proxy: {})", endpoint_cid_info.is_some());
        let state_container = inner_state!(session.state_container);
        let session_cid = return_if_none!(session.session_cid.get());
        let sess_ratchet = return_if_none!(
            get_orientation_safe_ratchet(
                header_entropy_bank_version,
                &state_container,
                endpoint_cid_info
            ),
            "Unable to obtain peer HR (P_CMD_PKT)"
        );

        let (header, payload) = return_if_none!(
            validation::aead::validate_custom(&sess_ratchet, &header, payload),
            "Unable to validate peer CMD packet"
        );
        let security_level = header.security_level.into();
        log::trace!(target: "citadel", "PEER CMD packet authenticated");
        (session_cid, sess_ratchet, payload, security_level)
    };

    let task = async move {
        let session = &session;
        let header = return_if_none!(Ref::new(&*header), "Malformed peer CMD header");

        match aux_cmd {
            packet_flags::cmd::aux::peer_cmd::GROUP_BROADCAST => {
                group_broadcast::process_group_broadcast(
                    session,
                    header,
                    &payload[..],
                    &sess_ratchet,
                    group_turn,
                )
                .await
            }

            packet_flags::cmd::aux::peer_cmd::SIGNAL => {
                let signal = return_if_none!(
                    PeerSignal::deserialize_from_vector(&payload[..]).ok(),
                    "Unable to deser PeerSignal packet"
                );
                let timestamp = session.time_tracker.get_global_time_ns();
                let ticket = header.context_info.get().into();
                if !session.is_server {
                    // forward the signal to the kernel, with some exceptions.
                    match &signal {
                        PeerSignal::Disconnect {
                            peer_conn_type: vconn,
                            disconnect_response: ref resp,
                            ref disconnect_token,
                            reason,
                        } => {
                            // The target is always "the other peer" — the CID
                            // that isn't ours. Vconns are keyed by peer CID,
                            // so we must resolve which CID in the signal is
                            // the remote peer relative to this client.
                            let target = if vconn.get_original_session_cid() == session_cid {
                                vconn.get_original_target_cid()
                            } else {
                                vconn.get_original_session_cid()
                            };

                            if inner_state!(session.state_container)
                                .is_stale_disconnect(target, disconnect_token.as_ref())
                            {
                                log::trace!(target: "citadel", "Rejecting stale P2P Disconnect signal from server for peer {} — token mismatch", target);
                                return Ok(PrimaryProcessorResult::Void);
                            }

                            let mut state_container = inner_mut_state!(session.state_container);
                            // A server that rebuilt the signal without its reason cannot hide it:
                            // the peer gave it on the connection's lane before disconnecting.
                            let reason = reported_reason(
                                *reason,
                                state_container
                                    .peer_closing_of(
                                        target,
                                        disconnect_token.map(|token| token.connection_id),
                                    )
                                    .as_ref(),
                            );
                            let signal = PeerSignal::Disconnect {
                                peer_conn_type: *vconn,
                                disconnect_response: resp.clone(),
                                disconnect_token: *disconnect_token,
                                reason,
                            };
                            let _ = state_container.end_virtual_connection(target);
                            let _ = state_container
                                .fail_transfers_with_peer(target, "the peer disconnected");

                            session.send_to_kernel(NodeResult::PeerEvent(PeerEvent {
                                event: signal,
                                ticket,
                                session_cid,
                            }))?;
                            return Ok(PrimaryProcessorResult::Void);
                        }

                        PeerSignal::DisconnectUDP { peer_conn_type, .. } => {
                            let target_cid = return_if_none!(get_resp_target_cid(
                                &peer_conn_type.as_virtual_connection()
                            ));
                            inner_mut_state!(session.state_container)
                                .remove_udp_channel(target_cid);
                            return Ok(PrimaryProcessorResult::Void);
                        }

                        PeerSignal::DeregistrationSuccess { peer_conn_type } => {
                            let peer_cid = peer_conn_type.get_original_target_cid();
                            log::trace!(target: "citadel", "[Deregistration] about to remove peer {peer_cid} from {session_cid} at the endpoint");
                            let acc_mgr = &session.account_manager;
                            let kernel_tx = &session.kernel_tx;

                            if (acc_mgr
                                .get_persistence_handler()
                                .deregister_p2p_as_client(session_cid, peer_cid)
                                .await?)
                                .is_none()
                            {
                                log::warn!(target: "citadel", "Unable to remove local group peer {peer_cid}");
                            }

                            kernel_tx.unbounded_send(NodeResult::PeerEvent(PeerEvent {
                                event: PeerSignal::DeregistrationSuccess {
                                    peer_conn_type: *peer_conn_type,
                                },
                                ticket,
                                session_cid,
                            }))?;
                            return Ok(PrimaryProcessorResult::Void);
                        }

                        PeerSignal::PostRegister {
                            peer_conn_type: vconn,
                            inviter_username: _peer_username,
                            invitee_username: _,
                            ticket_opt: ticket0,
                            invitee_response: Some(PeerResponse::Accept(Some(peer_username))),
                        } => {
                            let to_kernel = session.kernel_tx.clone();
                            let account_manager = session.account_manager.clone();

                            let peer_cid = vconn.get_original_session_cid();
                            let this_cid = vconn.get_original_target_cid();

                            match account_manager
                                .register_hyperlan_p2p_at_endpoints(
                                    this_cid,
                                    peer_cid,
                                    peer_username,
                                )
                                .await
                            {
                                Ok(_) => {
                                    log::trace!(target: "citadel", "Success registering at endpoints");
                                    to_kernel.unbounded_send(NodeResult::PeerEvent(PeerEvent {
                                        event: PeerSignal::PostRegister {
                                            peer_conn_type: *vconn,
                                            inviter_username: peer_username.clone(),
                                            invitee_username: None,
                                            ticket_opt: *ticket0,
                                            invitee_response: Some(PeerResponse::Accept(Some(
                                                peer_username.clone(),
                                            ))),
                                        },
                                        ticket,
                                        session_cid,
                                    }))?;
                                }

                                Err(err) => {
                                    log::error!(target: "citadel", "Unable to register at endpoints: {:?}", err);
                                    to_kernel.unbounded_send(NodeResult::PeerEvent(PeerEvent {
                                        event: PeerSignal::SignalError {
                                            ticket,
                                            error: err.into_string(),
                                            peer_connection_type: vconn.reverse(),
                                        },
                                        ticket,
                                        session_cid,
                                    }))?;
                                }
                            }

                            return Ok(PrimaryProcessorResult::Void);
                        }

                        PeerSignal::PostConnect {
                            peer_conn_type: conn,
                            ticket_opt: _,
                            invitee_response: Some(resp),
                            session_security_settings: endpoint_security_settings,
                            udp_mode: udp_enabled,
                            session_password: _,
                        } => {
                            log::trace!(target: "citadel", "Handling peer connect");
                            let accepted = matches!(resp, PeerResponse::Accept(_));
                            // the connection was mutually accepted. Now, we must begin the KEM subroutine
                            if accepted {
                                return match conn {
                                    PeerConnectionType::LocalGroupPeer {
                                        session_cid: original_session_cid,
                                        peer_cid: original_target_cid,
                                    } => {
                                        // this implies this node is receiving an accept_request. As such, we need to NOT
                                        // forward the signal quite yet, and instead, begin the key-exchange process in order to
                                        // establish a working [PeerChannel] system that has a custom post-quantum key and toolset
                                        // unique to the session.
                                        //let mut state_container = inner_mut!(session.state_container);
                                        //let peer_cid = conn.get_original_session_cid();

                                        // Nor above this node's maximum.
                                        if let Some(refused) = refuse_if_above_maximum(
                                            session.max_security_level,
                                            endpoint_security_settings.security_level,
                                            &mut inner_mut_state!(session.state_container),
                                            &session.kernel_tx,
                                            session_cid,
                                            *original_session_cid,
                                            ticket,
                                            &sess_ratchet,
                                            timestamp,
                                            security_level,
                                        ) {
                                            return refused;
                                        }
                                        // R-DIAL 3: never build a link below our own offer.
                                        let stamped_below = take_attempt_stamped_below(
                                            &mut inner_mut_state!(session.state_container),
                                            *original_session_cid,
                                            *endpoint_security_settings,
                                            ticket,
                                        );
                                        if let Some(attempt) = stamped_below {
                                            return refuse_stamp(
                                                &session.kernel_tx,
                                                session_cid,
                                                *original_session_cid,
                                                attempt,
                                                *endpoint_security_settings,
                                                ticket,
                                                &sess_ratchet,
                                                timestamp,
                                                security_level,
                                            );
                                        }

                                        let alice_constructor = return_if_none!(
                                            <R::Constructor as EndpointRatchetConstructor<R>>::new_alice(
                                                ConstructorOpts::new_vec_init(
                                                    endpoint_security_settings.crypto_params,
                                                    endpoint_security_settings.security_level
                                                ),
                                                conn.get_original_target_cid(),
                                                0,
                                            )
                                        );
                                        let transfer = return_if_none!(
                                            alice_constructor.stage0_alice(),
                                            "AliceConstructor None"
                                        );
                                        //log::trace!(target: "citadel", "0. Len: {}, {:?}", alice_pub_key.len(), &alice_pub_key[..10]);
                                        let msg_bytes = return_if_none!(
                                            SyncIO::serialize_to_vector(&transfer).ok()
                                        );

                                        let mut state_container =
                                            inner_mut_state!(session.state_container);

                                        // Our dial was accepted, but the pair already has a live
                                        // connection: the peer's dial won. Starting a second
                                        // exchange would replace that connection's KEM state
                                        // below, withdrawing its UDP channel offer on both ends.
                                        // The accept is refused back too: the peer (or, when the
                                        // server merged two dials, the peer's own dial) is
                                        // answered, and its attempt ends instead of being read
                                        // as a dial.
                                        if state_container
                                            .has_live_peer_connection(*original_session_cid)
                                        {
                                            let dial = state_container
                                                .outgoing_peer_connect_attempts
                                                .remove(original_session_cid);
                                            drop(state_container);
                                            let error = already_connected(*original_session_cid);
                                            log::info!(target: "citadel", "Dual-connect race: {original_target_cid} is already connected to {original_session_cid}; not starting a second exchange");
                                            // Only a dial this side still holds ends here. With
                                            // none, the exchange that made the live connection
                                            // consumed it and is handing its channel to that
                                            // dial's waiter, on the very ticket this accept
                                            // carries: an error there ended the dial first, and
                                            // its channel, delivered to nobody, closed the live
                                            // connection (agent crossed-open, 1 run in 21).
                                            if let Some(dial) = dial {
                                                session.send_to_kernel(NodeResult::PeerEvent(
                                                    PeerEvent {
                                                        event: PeerSignal::SignalError {
                                                            ticket: dial.ticket,
                                                            error: error.clone(),
                                                            peer_connection_type: conn.reverse(),
                                                        },
                                                        ticket: dial.ticket,
                                                        session_cid,
                                                    },
                                                ))?;
                                            }
                                            return refuse_accept(
                                                &sess_ratchet,
                                                session_cid,
                                                *original_session_cid,
                                                ticket,
                                                error,
                                                timestamp,
                                                security_level,
                                            );
                                        }

                                        // An accept answers a dial this side holds. Without one
                                        // (the dial ended, or the server merged a dial of the
                                        // peer's with a posting of ours that outlived it), there
                                        // is no session password to seal the exchange with and
                                        // nobody here waiting for it: refuse it back, and start
                                        // and record nothing.
                                        let Some(session_password) = held_dial_password(
                                            &state_container,
                                            *original_session_cid,
                                        ) else {
                                            drop(state_container);
                                            return refuse_accept(
                                                &sess_ratchet,
                                                session_cid,
                                                *original_session_cid,
                                                ticket,
                                                format!("No dial to peer {original_session_cid} is in progress"),
                                                timestamp,
                                                security_level,
                                            );
                                        };
                                        // Generate a unique connection ID for this P2P connection.
                                        // Exchanged during KEX so both peers share the same ID.
                                        let p2p_connection_id = Ticket::default();

                                        let mut peer_kem_state_container =
                                            PeerKemStateContainer::new(
                                                *endpoint_security_settings,
                                                *udp_enabled == UdpMode::Enabled,
                                                session_password.clone(),
                                            );

                                        peer_kem_state_container.constructor =
                                            Some(alice_constructor);
                                        peer_kem_state_container.p2p_connection_id =
                                            p2p_connection_id;
                                        let stage0_digest =
                                            return_if_none!(kex_auth::stage0_digest(
                                                &msg_bytes,
                                                *endpoint_security_settings,
                                                *udp_enabled,
                                                p2p_connection_id,
                                            ));
                                        peer_kem_state_container.stage0_digest =
                                            Some(stage0_digest);
                                        // This accepted dial makes us alice for the pair.
                                        // Record the role so the Stage0 tie-break and the
                                        // Stage2 handler can tell our alice constructor
                                        // apart from a bob constructor stored for the
                                        // same peer.
                                        peer_kem_state_container.local_is_initiator = true;
                                        let stage0_path = KexPath {
                                            initiator: Some(kex_path::local_offer(
                                                state_container
                                                    .peer_turn_configs
                                                    .get(original_session_cid),
                                            )),
                                            ..Default::default()
                                        };
                                        peer_kem_state_container.path = stage0_path.clone();

                                        // A second exchange must not replace an
                                        // in-progress one. The slot may hold a bob
                                        // constructor for a Stage0 we already answered
                                        // (its Stage2 is on its way), or an alice
                                        // constructor of our own dial. The Stage2
                                        // handler resolves whichever constructor
                                        // occupies the slot, so replacing it here
                                        // would finish the peer's Stage2 against the
                                        // wrong constructor and desync the ratchets
                                        // (#370). Keep the first exchange; drop this one.
                                        let exchange_in_progress = state_container
                                            .peer_kem_states
                                            .get(original_session_cid)
                                            .is_some_and(|kem| kem.constructor.is_some());
                                        if exchange_in_progress {
                                            drop(state_container);
                                            log::info!(target: "citadel", "Dual-connect race: dropping second key exchange with {original_session_cid}; first exchange still in progress");
                                            session.send_to_kernel(NodeResult::PeerEvent(
                                                PeerEvent {
                                                    event: PeerSignal::SignalError {
                                                        ticket,
                                                        error: format!("Already exchanging keys with peer {original_session_cid}"),
                                                        peer_connection_type: conn.reverse(),
                                                    },
                                                    ticket,
                                                    session_cid,
                                                },
                                            ))?;
                                            return Ok(PrimaryProcessorResult::Void);
                                        }

                                        state_container.peer_kem_states.insert(
                                            *original_session_cid,
                                            peer_kem_state_container,
                                        );
                                        let kex_identity = state_container.p2p_kex_identity.clone();

                                        drop(state_container);
                                        let stage0_auth = kex_auth::sign_stage(
                                            kex_identity.as_ref(),
                                            *original_target_cid,
                                            &P2pSealContext {
                                                initiator: *original_target_cid,
                                                responder: *original_session_cid,
                                                connection: p2p_connection_id,
                                            },
                                            &KexStage::Initiator {
                                                stage0: stage0_digest,
                                            },
                                        );
                                        // finally, prepare the signal and send outbound
                                        // signal: PeerSignal, pqc: &Rc<PostQuantumContainer>, entropy_bank: &EntropyBank, ticket: Ticket, timestamp: i64
                                        let signal = PeerSignal::Kex {
                                            peer_conn_type: PeerConnectionType::LocalGroupPeer {
                                                session_cid: *original_target_cid,
                                                peer_cid: *original_session_cid,
                                            },
                                            kex_payload: KeyExchangeProcess::Stage0(
                                                msg_bytes,
                                                *endpoint_security_settings,
                                                *udp_enabled,
                                                p2p_connection_id,
                                            ),
                                            sender_protocol_version:
                                                *crate::constants::PROTOCOL_VERSION,
                                            path: Some(stage0_path),
                                            auth: stage0_auth,
                                        };

                                        let stage0_peer_kem =
                                            packet_crafter::peer_cmd::craft_peer_signal(
                                                &sess_ratchet,
                                                signal,
                                                ticket,
                                                timestamp,
                                                security_level,
                                            )?;
                                        log::trace!(target: "citadel", "Sent peer KEM stage 0 outbound");
                                        // send to central server
                                        Ok(PrimaryProcessorResult::ReplyToSender(stage0_peer_kem))
                                    }

                                    _ => {
                                        log::error!(target: "citadel", "HyperWAN Functionality not yet enabled");
                                        Ok(PrimaryProcessorResult::Void)
                                    }
                                };
                            } else {
                                // Our dial was refused: it is no longer an attempt. Left in place,
                                // the entry makes the peer's own later dial look simultaneous, and
                                // the higher CID defers to a dial of its own that already ended --
                                // the peer's attempt then waits forever (seen live: "Resume" after a
                                // declined redial never reconnected).
                                inner_mut_state!(session.state_container)
                                    .outgoing_peer_connect_attempts
                                    .remove(&conn.get_original_session_cid());
                                // Send error to kernel for peer connect fail. Reason: did not accept
                                session.send_to_kernel(NodeResult::PeerEvent(PeerEvent {
                                    event: PeerSignal::SignalError {
                                        ticket,
                                        error: "Peer did not accept connection".to_string(),
                                        peer_connection_type: conn.reverse(),
                                    },
                                    ticket,
                                    session_cid,
                                }))?;
                            }
                        }

                        PeerSignal::Kex {
                            peer_conn_type: conn,
                            kex_payload: kep,
                            sender_protocol_version: peer_protocol_version,
                            path: kex_path_in,
                            auth: kex_auth_in,
                        } => {
                            if let Err(err) = check_peer_protocol_version(*peer_protocol_version) {
                                return refuse_link(
                                    &mut inner_mut_state!(session.state_container),
                                    &session.kernel_tx,
                                    session_cid,
                                    conn.get_original_session_cid(),
                                    err.into_string(),
                                    ticket,
                                    &sess_ratchet,
                                    timestamp,
                                    security_level,
                                );
                            }
                            let peer_protocol_version = &Some(*peer_protocol_version);
                            return match kep {
                                KeyExchangeProcess::Stage0(
                                    transfer,
                                    session_security_settings,
                                    udp_enabled,
                                    p2p_connection_id,
                                ) => {
                                    log::trace!(target: "citadel", "RECV STAGE 0 PEER KEM");
                                    // We generate bob's pqc, as well as a nonce
                                    //let mut state_container = inner_mut!(session.state_container);
                                    //let this_cid = conn.get_original_target_cid();
                                    let peer_cid = conn.get_original_session_cid();
                                    if let Some(refused) = refuse_if_above_maximum(
                                        session.max_security_level,
                                        session_security_settings.security_level,
                                        &mut inner_mut_state!(session.state_container),
                                        &session.kernel_tx,
                                        session_cid,
                                        peer_cid,
                                        ticket,
                                        &sess_ratchet,
                                        timestamp,
                                        security_level,
                                    ) {
                                        return refused;
                                    }
                                    let transfer_deser = return_if_none!(
                                        SyncIO::deserialize_from_vector(transfer).ok()
                                    );
                                    let this_cid = conn.get_original_target_cid();
                                    let seal_context = P2pSealContext {
                                        initiator: peer_cid,
                                        responder: this_cid,
                                        connection: *p2p_connection_id,
                                    };
                                    let stage0_digest = return_if_none!(kex_auth::stage0_digest(
                                        transfer,
                                        *session_security_settings,
                                        *udp_enabled,
                                        *p2p_connection_id,
                                    ));
                                    // The identity port is asked, and a first pin awaited, with
                                    // none of this node's state held.
                                    let kex_port = inner_state!(session.state_container)
                                        .p2p_kex_identity
                                        .clone();
                                    let kex_verdict = kex_auth::authenticate(
                                        kex_port.as_ref(),
                                        this_cid,
                                        peer_cid,
                                        kex_auth_in.as_ref(),
                                        &kex_auth::transcript_body(
                                            &seal_context,
                                            &KexStage::Initiator {
                                                stage0: stage0_digest,
                                            },
                                        ),
                                    )
                                    .await;

                                    let mut state_container =
                                        inner_mut_state!(session.state_container);

                                    // A live connection's KEM state holds its UDP channel
                                    // offer: a second exchange must not replace it.
                                    if state_container.has_live_peer_connection(peer_cid) {
                                        log::info!(target: "citadel", "Dual-connect race: dropping Stage0 from {peer_cid}, already connected");
                                        return Ok(PrimaryProcessorResult::Void);
                                    }

                                    // R-DIAL 3, bob's side: the exchange alice started must not
                                    // be below the offer we made for this link.
                                    if let Some(attempt) = take_attempt_stamped_below(
                                        &mut state_container,
                                        peer_cid,
                                        *session_security_settings,
                                        ticket,
                                    ) {
                                        drop(state_container);
                                        return refuse_stamp(
                                            &session.kernel_tx,
                                            session_cid,
                                            peer_cid,
                                            attempt,
                                            *session_security_settings,
                                            ticket,
                                            &sess_ratchet,
                                            timestamp,
                                            security_level,
                                        );
                                    }

                                    // Guard: during simultaneous P2P connect, both peers
                                    // run Accept handlers, each storing an alice_constructor
                                    // in peer_kem_states. When the other peer's Stage0
                                    // arrives, overwriting the kem_state would destroy our
                                    // alice_constructor, corrupting the in-progress exchange.
                                    // Use CID tiebreaker: the exchange initiated by the
                                    // lower CID wins. Both peers see the same CID pair, so
                                    // both make the same decision regardless of timing.
                                    if let Some(existing_kem) =
                                        state_container.peer_kem_states.get(&peer_cid)
                                    {
                                        if existing_kem.constructor.is_some() {
                                            let our_cid = conn.get_original_target_cid();
                                            // If the slot holds a bob constructor, we are
                                            // mid-exchange as bob for this peer's Stage0
                                            // and its Stage2 is on its way. The CID
                                            // tie-break below only arbitrates two alice
                                            // constructors (a simultaneous dial); against
                                            // a bob exchange, replacing the slot would
                                            // orphan that Stage2 (#370). Drop this Stage0
                                            // regardless of CID order.
                                            if !existing_kem.local_is_initiator {
                                                log::info!(target: "citadel",
                                                    "Simultaneous P2P KEX race: dropping \
                                                     Stage0 from {peer_cid} (our in-progress \
                                                     bob exchange takes priority)");
                                                drop(state_container);
                                                return Ok(PrimaryProcessorResult::Void);
                                            }
                                            if crate::proto::peer::pair_role::leads(
                                                our_cid, peer_cid,
                                            ) {
                                                log::info!(target: "citadel",
                                                    "Simultaneous P2P KEX race: dropping \
                                                     Stage0 from {peer_cid} (our exchange as \
                                                     lower CID {our_cid} takes priority)");
                                                drop(state_container);
                                                return Ok(PrimaryProcessorResult::Void);
                                            }
                                            log::info!(target: "citadel",
                                                "Simultaneous P2P KEX race: replacing our \
                                                 exchange with Stage0 from {peer_cid} (peer \
                                                 has lower CID, takes priority)");
                                        }
                                    }

                                    // This node stores a session password for a peer only
                                    // when it asks to connect or accepts the peer's request, so
                                    // without one there is no request this exchange answers.
                                    let Some(session_password) =
                                        state_container.get_session_password(peer_cid).cloned()
                                    else {
                                        log::warn!(target: "citadel", "Refusing a key exchange from {peer_cid}: no connection request with it");
                                        return Ok(PrimaryProcessorResult::Void);
                                    };
                                    let peer_kex_identity = match kex_verdict {
                                        Ok(identity) => identity,
                                        Err(error) => {
                                            return refuse_link(
                                                &mut state_container,
                                                &session.kernel_tx,
                                                session_cid,
                                                peer_cid,
                                                error,
                                                ticket,
                                                &sess_ratchet,
                                                timestamp,
                                                security_level,
                                            );
                                        }
                                    };
                                    let psks = exchange_psks(&session_password, seal_context);

                                    let mut bob_constructor = return_if_none!(
                                        <R::Constructor as EndpointRatchetConstructor<R>>::new_bob(
                                            conn.get_original_target_cid(),
                                            ConstructorOpts::new_vec_init(
                                                session_security_settings.crypto_params,
                                                session_security_settings.security_level,
                                            ),
                                            transfer_deser,
                                            &psks,
                                        )
                                    );
                                    let transfer = return_if_none!(bob_constructor.stage0_bob());
                                    let bob_transfer =
                                        return_if_none!(transfer.serialize_to_vector().ok());

                                    let local_is_file_transfer_compat = session
                                        .account_manager
                                        .get_backend_type()
                                        .stores_streamed_objects();

                                    // Echo Alice's path offer back beside ours, for the server.
                                    let stage1_path = KexPath {
                                        initiator: kex_path_in.as_ref().and_then(|p| p.initiator),
                                        responder: Some(kex_path::local_offer(
                                            state_container.peer_turn_configs.get(&peer_cid),
                                        )),
                                        plan: None,
                                    };
                                    // Echo back the p2p_connection_id from Stage0
                                    let stage1_digest = return_if_none!(kex_auth::stage1_digest(
                                        &bob_transfer,
                                        local_is_file_transfer_compat,
                                        *p2p_connection_id,
                                    ));
                                    let stage1_signal_path = stage1_path.clone();
                                    let mut state_container_kem = PeerKemStateContainer::new(
                                        *session_security_settings,
                                        *udp_enabled == UdpMode::Enabled,
                                        session_password,
                                    );
                                    state_container_kem.constructor = Some(bob_constructor);
                                    state_container_kem.p2p_connection_id = *p2p_connection_id;
                                    state_container_kem.path = stage1_path;
                                    state_container_kem.peer_kex_identity = Some(peer_kex_identity);
                                    state_container_kem.answered_ticket = Some(ticket);
                                    state_container
                                        .peer_kem_states
                                        .insert(peer_cid, state_container_kem);

                                    drop(state_container);
                                    let stage1_auth = kex_auth::sign_stage(
                                        kex_port.as_ref(),
                                        this_cid,
                                        &seal_context,
                                        &KexStage::Responder {
                                            stage0: stage0_digest,
                                            stage1: stage1_digest,
                                        },
                                    );
                                    let signal = PeerSignal::Kex {
                                        peer_conn_type: conn.reverse(),
                                        kex_payload: KeyExchangeProcess::Stage1(
                                            bob_transfer,
                                            None,
                                            local_is_file_transfer_compat,
                                            *p2p_connection_id,
                                        ),
                                        sender_protocol_version:
                                            *crate::constants::PROTOCOL_VERSION,
                                        path: Some(stage1_signal_path),
                                        auth: stage1_auth,
                                    };

                                    let stage1_kem = packet_crafter::peer_cmd::craft_peer_signal(
                                        &sess_ratchet,
                                        signal,
                                        ticket,
                                        timestamp,
                                        security_level,
                                    )?;
                                    log::trace!(target: "citadel", "Sent stage 1 peer KEM");
                                    Ok(PrimaryProcessorResult::ReplyToSender(stage1_kem))
                                }

                                KeyExchangeProcess::Stage1(
                                    transfer,
                                    Some(bob_nat_info),
                                    peer_file_transfer_compat,
                                    echoed_connection_id,
                                ) => {
                                    // Here, we finalize the creation of the pqc for alice, and then, generate the new toolset
                                    // The toolset gets encrypted to ensure the central server doesn't see the toolset. This is
                                    // to combat a "chinese communist hijack" scenario wherein a rogue government takes over our
                                    // central servers
                                    log::trace!(target: "citadel", "RECV STAGE 1 PEER KEM");
                                    //let security_level = session.security_level;

                                    // The peer's Stage1 is checked, and a first pin awaited,
                                    // with none of this node's state held: what it is checked
                                    // against is read first, and must still hold below.
                                    let (kex_port, kex_checked) = {
                                        let state_container = inner_state!(session.state_container);
                                        let exchange = state_container
                                            .peer_kem_states
                                            .get(&conn.get_original_session_cid())
                                            .filter(|kem| kem.constructor.is_some())
                                            .map(|kem| (kem.p2p_connection_id, kem.stage0_digest));
                                        (state_container.p2p_kex_identity.clone(), exchange)
                                    };
                                    let kex_verdict = match kex_checked {
                                        Some((connection, Some(stage0_digest))) => {
                                            let stage1_digest =
                                                return_if_none!(kex_auth::stage1_digest(
                                                    transfer,
                                                    *peer_file_transfer_compat,
                                                    *echoed_connection_id,
                                                ));
                                            let context = P2pSealContext {
                                                initiator: conn.get_original_target_cid(),
                                                responder: conn.get_original_session_cid(),
                                                connection,
                                            };
                                            let body = kex_auth::transcript_body(
                                                &context,
                                                &KexStage::Responder {
                                                    stage0: stage0_digest,
                                                    stage1: stage1_digest,
                                                },
                                            );
                                            Some((
                                                connection,
                                                kex_auth::authenticate(
                                                    kex_port.as_ref(),
                                                    context.initiator,
                                                    context.responder,
                                                    kex_auth_in.as_ref(),
                                                    &body,
                                                )
                                                .await,
                                            ))
                                        }
                                        _ => None,
                                    };
                                    let (
                                        hole_punch_compat_stream,
                                        channel,
                                        udp_rx_opt,
                                        sync_instant,
                                        endpoint_ratchet,
                                        local_outgoing_attempt_metadata,
                                        needs_turn,
                                        kem_session_security_settings,
                                        peer_cid,
                                        hole_punch_cancel_rx,
                                    ) = {
                                        let mut state_container =
                                            inner_mut_state!(session.state_container);
                                        let peer_cid = conn.get_original_session_cid();
                                        let this_cid = conn.get_original_target_cid();
                                        // Stage1 finishes an exchange we started, so the slot
                                        // must hold our constructor; anything else there (a live
                                        // connection's state) is not this exchange's to take.
                                        if !state_container
                                            .peer_kem_states
                                            .get(&peer_cid)
                                            .is_some_and(|kem| kem.constructor.is_some())
                                        {
                                            log::info!(target: "citadel", "Dual-connect race: Stage1 from {peer_cid} answers no exchange of ours; ignored");
                                            return Ok(PrimaryProcessorResult::Void);
                                        }
                                        let mut kem_state = return_if_none!(state_container
                                            .peer_kem_states
                                            .remove(&peer_cid));
                                        let session_security_settings =
                                            kem_state.session_security_settings;
                                        let security_level =
                                            session_security_settings.security_level;
                                        let mut alice_constructor =
                                            return_if_none!(kem_state.constructor.take());
                                        let deser = return_if_none!(
                                            SyncIO::deserialize_from_vector(transfer).ok(),
                                            "bad deser"
                                        );

                                        let seal_context = P2pSealContext {
                                            initiator: this_cid,
                                            responder: peer_cid,
                                            connection: kem_state.p2p_connection_id,
                                        };
                                        // Checked above against this exchange; another one
                                        // in the slot now is not what was checked.
                                        let verdict = match kex_verdict {
                                            Some((checked, verdict))
                                                if checked == kem_state.p2p_connection_id =>
                                            {
                                                verdict
                                            }
                                            _ => {
                                                log::info!(target: "citadel", "Dual-connect race: the exchange with {peer_cid} changed while its Stage1 was checked; ignored");
                                                state_container
                                                    .peer_kem_states
                                                    .insert(peer_cid, kem_state);
                                                return Ok(PrimaryProcessorResult::Void);
                                            }
                                        };
                                        let peer_kex_identity = match verdict {
                                            Ok(identity) => identity,
                                            Err(error) => {
                                                return refuse_link(
                                                    &mut state_container,
                                                    &session.kernel_tx,
                                                    session_cid,
                                                    peer_cid,
                                                    error,
                                                    ticket,
                                                    &sess_ratchet,
                                                    timestamp,
                                                    security_level,
                                                );
                                            }
                                        };
                                        let psks = exchange_psks(
                                            &kem_state.session_password,
                                            seal_context,
                                        );
                                        if let Err(err) =
                                            alice_constructor.stage1_alice(deser, &psks)
                                        {
                                            log::warn!(target: "citadel", "Failed to complete key exchange for {session_cid} | Wrong session passwords? Err: {err:?}");
                                            send_dc_signal_peer(
                                                session,
                                                ticket,
                                                format!("{err:?}"),
                                            )?;
                                            // Send the error signal to the peer
                                            let error_signal = PeerSignal::SignalError {
                                                ticket,
                                                error: err.into_string(),
                                                peer_connection_type: conn.reverse(),
                                            };
                                            let error_packet =
                                                packet_crafter::peer_cmd::craft_peer_signal(
                                                    &sess_ratchet,
                                                    error_signal,
                                                    ticket,
                                                    timestamp,
                                                    security_level,
                                                )?;
                                            return Ok(PrimaryProcessorResult::ReplyToSender(
                                                error_packet,
                                            ));
                                        }
                                        let ratchet = return_if_none!(
                                            alice_constructor.finish_with_custom_cid(this_cid)
                                        );
                                        let endpoint_ratchet = ratchet.clone();
                                        // now, create a new toolset and encrypt it
                                        // NOTE: when this toolset gets transmitted, it retains this_cid
                                        // As such, the other end MUST change the CID internally for BOTH
                                        // toolset AND the single entropy_bank
                                        let toolset = Toolset::new(this_cid, ratchet);
                                        // now, register the loaded PQC + toolset into the virtual conn
                                        // Use CID comparison as deterministic tie-breaker for is_initiator
                                        // This ensures consistent behavior even under race conditions
                                        let local_is_initiator =
                                            crate::proto::peer::pair_role::follows(
                                                this_cid, peer_cid,
                                            );
                                        log::trace!(target: "citadel", "P2P session {this_cid} <-> {peer_cid}: local_is_initiator={local_is_initiator} (CID comparison)");
                                        let peer_crypto =
                                            PeerSessionCrypto::new(toolset, local_is_initiator);
                                        let hole_punch_key =
                                            CompatStreamKey::Live(peer_crypto.clone());
                                        let vconn_type = VirtualConnectionType::LocalGroupPeer {
                                            session_cid: this_cid,
                                            peer_cid,
                                        };
                                        let (needs_turn, bob_predicted_socket_addr) = bob_nat_info
                                            .generate_proper_listener_connect_addr(
                                                &session.local_nat_type,
                                            );
                                        log::trace!(target: "citadel", "[NAT] Peer addr as observed by the Citadel server (diagnostic, unverified): {:?} || needs TURN? {}", bob_predicted_socket_addr, needs_turn);
                                        let udp_rx_opt = kem_state.udp_channel_sender.rx.take();
                                        let local_is_file_transfer_compat = session
                                            .account_manager
                                            .get_backend_type()
                                            .stores_streamed_objects();

                                        let p2p_connection_id = kem_state.p2p_connection_id;
                                        let channel = match state_container
                                            .create_virtual_connection(
                                                //bob_predicted_socket_addr,
                                                session_security_settings,
                                                ticket,
                                                peer_cid,
                                                vconn_type,
                                                peer_crypto,
                                                session,
                                                local_is_file_transfer_compat
                                                    && *peer_file_transfer_compat,
                                                p2p_connection_id,
                                                *peer_protocol_version,
                                            ) {
                                            Ok(ch) => ch,
                                            Err(err) => {
                                                log::info!(target: "citadel", "Dual-connect race: duplicate Kex suppressed (Stage1, peer {peer_cid}): {err}");
                                                return Ok(PrimaryProcessorResult::Void);
                                            }
                                        }
                                        .with_kex_identity(peer_kex_identity);
                                        // load the channel now that the keys have been exchanged

                                        // Create cancellation channel for hole punch operation.
                                        // The sender is stored in the KEM state - when the KEM state is
                                        // dropped (on disconnect/failure), the sender drops and the
                                        // receiver signals cancellation to the hole punch operation.
                                        let (hole_punch_cancel_tx, hole_punch_cancel_rx) =
                                            oneshot::channel();
                                        kem_state.local_is_initiator = true;
                                        kem_state.hole_punch_cancel_tx = Some(hole_punch_cancel_tx);
                                        // Our own offer from Stage0, and Bob's echoed back.
                                        let stage2_path = KexPath {
                                            initiator: kem_state.path.initiator,
                                            responder: kex_path_in
                                                .as_ref()
                                                .and_then(|p| p.responder),
                                            plan: None,
                                        };
                                        state_container.peer_kem_states.insert(peer_cid, kem_state);
                                        log::trace!(target: "citadel", "Virtual connection forged on endpoint tuple {this_cid} -> {peer_cid}");

                                        let header_time = header.timestamp.get();
                                        let (sync_instant, sync_time_ns) =
                                            calculate_sync_time(timestamp, header_time);
                                        // now that the virtual connection is created on this end, we need to do the same to the other end
                                        let signal = PeerSignal::Kex {
                                            peer_conn_type: conn.reverse(),
                                            kex_payload: KeyExchangeProcess::Stage2(
                                                sync_time_ns,
                                                None,
                                                local_is_file_transfer_compat,
                                            ),
                                            sender_protocol_version:
                                                *crate::constants::PROTOCOL_VERSION,
                                            path: Some(stage2_path),
                                            auth: None,
                                        };

                                        let endpoint_security_level =
                                            endpoint_ratchet.get_default_security_level();
                                        let hole_punch_compat_stream =
                                            ReliableOrderedCompatStream::<R>::new(
                                                return_if_none!(session.to_primary_stream.clone()),
                                                &mut state_container,
                                                peer_cid,
                                                hole_punch_key,
                                                endpoint_security_level,
                                            );
                                        let local_outgoing_attempt_metadata = state_container
                                            .outgoing_peer_connect_attempts
                                            .remove(&peer_cid);
                                        drop(state_container);

                                        // we need to use the session pqc since this signal needs to get processed by the center node
                                        let stage2_kem_packet =
                                            packet_crafter::peer_cmd::craft_peer_signal(
                                                &sess_ratchet,
                                                signal,
                                                ticket,
                                                timestamp,
                                                security_level,
                                            )?;
                                        log::trace!(target: "citadel", "Sent stage 2 peer KEM");

                                        session.send_to_primary_stream(None, stage2_kem_packet)?;

                                        (
                                            hole_punch_compat_stream,
                                            channel,
                                            udp_rx_opt,
                                            sync_instant,
                                            endpoint_ratchet,
                                            local_outgoing_attempt_metadata,
                                            needs_turn,
                                            session_security_settings,
                                            peer_cid,
                                            hole_punch_cancel_rx,
                                        )
                                    };

                                    // The channel is usable over the relay now; the pair's path
                                    // work releases it and upgrades it in the background.
                                    launch_link(LaunchedPair {
                                        session: session.clone(),
                                        peer_connection_type: conn.reverse(),
                                        ticket,
                                        peer_nat_info: bob_nat_info.clone(),
                                        channel,
                                        udp_rx_opt,
                                        hole_punch_compat_stream,
                                        endpoint_ratchet,
                                        peer_cid,
                                        sync_instant,
                                        node_type: RelativeNodeType::Initiator,
                                        kem_settings: kem_session_security_settings,
                                        outgoing: local_outgoing_attempt_metadata,
                                        needs_turn,
                                        cancel_rx: hole_punch_cancel_rx,
                                        kex_path: kex_path_in.clone(),
                                        turn: take_turn_config(session, peer_cid),
                                    });

                                    Ok(PrimaryProcessorResult::Void)
                                }

                                KeyExchangeProcess::Stage2(
                                    sync_time_ns,
                                    Some(alice_nat_info),
                                    peer_file_transfer_compat,
                                ) => {
                                    // NEW UPDATE: now that we know the other side successfully created its toolset,
                                    // calculate sync time then begin the hole punch subroutine
                                    log::trace!(target: "citadel", "RECV STAGE 2 PEER KEM");
                                    let peer_cid = conn.get_original_session_cid();
                                    let this_cid = conn.get_original_target_cid();
                                    //let security_level = session.security_level;
                                    let (
                                        hole_punch_compat_stream,
                                        channel,
                                        udp_rx_opt,
                                        endpoint_ratchet,
                                        delivery,
                                        needs_turn,
                                        kem_session_security_settings,
                                        hole_punch_cancel_rx,
                                    ) = {
                                        let mut state_container =
                                            inner_mut_state!(session.state_container);
                                        let kem = return_if_none!(state_container
                                            .peer_kem_states
                                            .get_mut(&peer_cid));
                                        // Stage2 completes an exchange we answer as bob.
                                        // If the slot instead holds our alice
                                        // constructor, the exchange state is
                                        // inconsistent (a second exchange replaced
                                        // the bob entry this Stage2 belongs to, #370);
                                        // finishing with it would build a ratchet the
                                        // peer cannot match. Drop the Stage2.
                                        if kem.local_is_initiator {
                                            log::info!(target: "citadel", "Dual-connect race: Stage2 from {peer_cid} matched no bob exchange of ours; ignored");
                                            return Ok(PrimaryProcessorResult::Void);
                                        }
                                        // Create cancellation channel for hole punch operation.
                                        // When disconnect occurs, KEM state is dropped, which drops
                                        // the sender and cancels any in-progress hole punch.
                                        let (hole_punch_cancel_tx, hole_punch_cancel_rx) =
                                            oneshot::channel();
                                        kem.hole_punch_cancel_tx = Some(hole_punch_cancel_tx);
                                        let session_security_settings =
                                            kem.session_security_settings;
                                        // since the AES-GCM was a success, we can now entrust that the toolset is perfectly symmetric to the
                                        // other side's toolset
                                        let bob_constructor =
                                            return_if_none!(kem.constructor.take());
                                        let peer_kex_identity =
                                            return_if_none!(kem.peer_kex_identity.take());
                                        let udp_rx_opt = kem.udp_channel_sender.rx.take();
                                        let endpoint_ratchet = return_if_none!(
                                            bob_constructor.finish_with_custom_cid(this_cid)
                                        );
                                        let endpoint_security_level =
                                            endpoint_ratchet.get_default_security_level();
                                        let toolset =
                                            Toolset::new(this_cid, endpoint_ratchet.clone());
                                        // Use CID comparison as deterministic tie-breaker for is_initiator
                                        // This ensures consistent behavior even under race conditions
                                        let local_is_initiator =
                                            crate::proto::peer::pair_role::follows(
                                                this_cid, peer_cid,
                                            );
                                        log::trace!(target: "citadel", "P2P session {this_cid} <-> {peer_cid}: local_is_initiator={local_is_initiator} (CID comparison)");
                                        let peer_crypto =
                                            PeerSessionCrypto::new(toolset, local_is_initiator);
                                        let hole_punch_key =
                                            CompatStreamKey::Live(peer_crypto.clone());

                                        // create an endpoint vconn
                                        let vconn_type = VirtualConnectionType::LocalGroupPeer {
                                            session_cid: this_cid,
                                            peer_cid,
                                        };
                                        let (needs_turn, alice_predicted_socket_addr) =
                                            alice_nat_info.generate_proper_listener_connect_addr(
                                                &session.local_nat_type,
                                            );
                                        let local_is_file_transfer_compat = session
                                            .account_manager
                                            .get_backend_type()
                                            .stores_streamed_objects();

                                        log::trace!(target: "citadel", "[NAT] Peer addr as observed by the Citadel server (diagnostic, unverified): {:?} || needs TURN? {}", alice_predicted_socket_addr, needs_turn);

                                        let p2p_connection_id = kem.p2p_connection_id;
                                        let answered_ticket = kem.answered_ticket;
                                        let channel = match state_container
                                            .create_virtual_connection(
                                                //alice_predicted_socket_addr,
                                                session_security_settings,
                                                ticket,
                                                peer_cid,
                                                vconn_type,
                                                peer_crypto,
                                                session,
                                                local_is_file_transfer_compat
                                                    && *peer_file_transfer_compat,
                                                p2p_connection_id,
                                                *peer_protocol_version,
                                            ) {
                                            Ok(ch) => ch,
                                            Err(err) => {
                                                log::info!(target: "citadel", "Dual-connect race: duplicate Kex suppressed (Stage2, peer {peer_cid}): {err}");
                                                return Ok(PrimaryProcessorResult::Void);
                                            }
                                        }
                                        .with_kex_identity(peer_kex_identity);

                                        log::trace!(target: "citadel", "Virtual connection forged on endpoint tuple {this_cid} -> {peer_cid}");
                                        let delivery = state_container
                                            .outgoing_peer_connect_attempts
                                            .remove(&peer_cid)
                                            .map(|attempt| {
                                                displaced_accept::deliver(
                                                    attempt,
                                                    answered_ticket,
                                                    session_security_settings,
                                                )
                                            });
                                        let hole_punch_compat_stream =
                                            ReliableOrderedCompatStream::<R>::new(
                                                return_if_none!(session.to_primary_stream.clone()),
                                                &mut state_container,
                                                peer_cid,
                                                hole_punch_key,
                                                endpoint_security_level,
                                            );
                                        (
                                            hole_punch_compat_stream,
                                            channel,
                                            udp_rx_opt,
                                            endpoint_ratchet,
                                            delivery,
                                            needs_turn,
                                            session_security_settings,
                                            hole_punch_cancel_rx,
                                        )
                                    };
                                    let (local_outgoing_connection_attempt_metadata, refused_dial) =
                                        delivery.map_or((None, None), |delivery| {
                                            (Some(delivery.channel_to), delivery.refused_dial)
                                        });
                                    if let Some((dial_ticket, error)) = refused_dial {
                                        log::warn!(target: "citadel", "R-DIAL: the accepted link to {peer_cid} answers a stronger dial: {error}");
                                        session.send_to_kernel(NodeResult::PeerEvent(
                                            PeerEvent {
                                                event: PeerSignal::SignalError {
                                                    ticket: dial_ticket,
                                                    error,
                                                    peer_connection_type: conn.reverse(),
                                                },
                                                ticket: dial_ticket,
                                                session_cid,
                                            },
                                        ))?;
                                    }

                                    let diff = Duration::from_nanos(i64::abs(
                                        timestamp - *sync_time_ns,
                                    )
                                        as u64);
                                    let sync_instant = Instant::now() + diff;
                                    // The channel is usable over the relay now; the pair's path
                                    // work releases it and upgrades it in the background.
                                    launch_link(LaunchedPair {
                                        session: session.clone(),
                                        peer_connection_type: conn.reverse(),
                                        ticket,
                                        peer_nat_info: alice_nat_info.clone(),
                                        channel,
                                        udp_rx_opt,
                                        hole_punch_compat_stream,
                                        endpoint_ratchet,
                                        peer_cid,
                                        sync_instant,
                                        node_type: RelativeNodeType::Receiver,
                                        kem_settings: kem_session_security_settings,
                                        outgoing: local_outgoing_connection_attempt_metadata,
                                        needs_turn,
                                        cancel_rx: hole_punch_cancel_rx,
                                        kex_path: kex_path_in.clone(),
                                        turn: take_turn_config(session, peer_cid),
                                    });

                                    Ok(PrimaryProcessorResult::Void)
                                }

                                KeyExchangeProcess::HolePunchFailed => {
                                    log::trace!(target: "citadel", "RECV HolePunchFailed");
                                    // TODO/optional: for future consideration, but is currently not at all necessary
                                    Ok(PrimaryProcessorResult::Void)
                                }

                                _ => {
                                    log::error!(target: "citadel", "INVALID KEM signal");
                                    Ok(PrimaryProcessorResult::Void)
                                }
                            };
                        }

                        // Client-side handling for incoming PostConnect request with no response.
                        // This handles the race condition where both peers send PostConnect
                        // simultaneously and the server-side simultaneous detection fails.
                        // We use a CID-based tiebreaker: only the side with the lower CID auto-accepts.
                        PeerSignal::PostConnect {
                            peer_conn_type: conn,
                            invitee_response: None,
                            session_security_settings: endpoint_security_settings,
                            udp_mode: udp_enabled,
                            ..
                        } => {
                            let peer_cid = conn.get_original_session_cid();
                            if let Err(above) = session
                                .max_security_level
                                .check(endpoint_security_settings.security_level)
                            {
                                log::warn!(target: "citadel", "Declining a dial from {peer_cid}: {above}");
                                return decline_dial(
                                    &sess_ratchet,
                                    *conn,
                                    ticket,
                                    *endpoint_security_settings,
                                    *udp_enabled,
                                    timestamp,
                                    security_level,
                                );
                            }
                            let (our_offer, connected, exchanging) = {
                                let state_container = inner_state!(session.state_container);
                                (
                                    state_container
                                        .outgoing_peer_connect_attempts
                                        .get(&peer_cid)
                                        .map(|dial| dial.session_security_settings),
                                    state_container.has_live_peer_connection(peer_cid),
                                    state_container
                                        .peer_kem_states
                                        .get(&peer_cid)
                                        .is_some_and(|kem| kem.constructor.is_some()),
                                )
                            };

                            let has_outgoing = our_offer.is_some();
                            if has_outgoing && connected {
                                // Both sides dialled again over a live connection. Accepting
                                // here would replace its KEM state (and UDP offer) below; the
                                // live connection already won, so neither dial goes ahead.
                                // Nothing else would answer the peer's dial, so it is
                                // declined: the peer hears now rather than at its timeout, and
                                // the server drops the dial's posting.
                                log::info!(target: "citadel", "Dual-connect race: {session_cid} declining PostConnect from {peer_cid}, already connected");
                                return decline_dial(
                                    &sess_ratchet,
                                    *conn,
                                    ticket,
                                    *endpoint_security_settings,
                                    *udp_enabled,
                                    timestamp,
                                    security_level,
                                );
                            }

                            if has_outgoing && exchanging {
                                // Our dial was accepted and its exchange is under way (or we
                                // are answering the peer's). Auto-accepting would empty that
                                // exchange's slot below, and the peer, already in it, drops
                                // the second exchange this accept starts (first exchange
                                // wins): neither would finish. The exchange in progress
                                // connects the pair and answers the peer's dial too: the
                                // peer's channel takes over its dial's attempt. Declining it
                                // would end that attempt under the exchange. Its posting can
                                // outlive this, but it was made over the pair's live route, so
                                // the server never merges it with a later dial
                                // (`Crossing::OverLiveLink`).
                                log::info!(target: "citadel", "Dual-connect race: {session_cid} ignoring PostConnect from {peer_cid}; a key exchange with it is in progress");
                                return Ok(PrimaryProcessorResult::Void);
                            }

                            if let Some(our_offer) = our_offer {
                                // Both sides are trying to connect to each other.
                                // Use CID-based tiebreaker: lower CID auto-accepts.
                                let we_are_lower =
                                    crate::proto::peer::pair_role::leads(session_cid, peer_cid);
                                if we_are_lower {
                                    log::trace!(target: "citadel", "Simultaneous connect detected client-side: {session_cid} auto-accepting incoming PostConnect from {peer_cid}");
                                    // Nobody was asked to accept: both dialled. The link
                                    // takes the stronger of the two offers.
                                    let endpoint_security_settings =
                                        &stronger_offer(*endpoint_security_settings, our_offer);

                                    // Store peer KEM state for the incoming connection
                                    let mut state_container =
                                        inner_mut_state!(session.state_container);
                                    let session_password = state_container
                                        .get_session_password(peer_cid)
                                        .cloned()
                                        .unwrap_or_default();
                                    let peer_kem_state_container = PeerKemStateContainer::new(
                                        *endpoint_security_settings,
                                        *udp_enabled == UdpMode::Enabled,
                                        session_password,
                                    );
                                    state_container
                                        .peer_kem_states
                                        .insert(peer_cid, peer_kem_state_container);
                                    drop(state_container);

                                    // Send Accept response back to server
                                    let accept_signal = PeerSignal::PostConnect {
                                        peer_conn_type: conn.reverse(),
                                        ticket_opt: Some(ticket),
                                        invitee_response: Some(PeerResponse::Accept(None)),
                                        session_security_settings: *endpoint_security_settings,
                                        udp_mode: *udp_enabled,
                                        session_password: None,
                                    };

                                    let packet = packet_crafter::peer_cmd::craft_peer_signal(
                                        &sess_ratchet,
                                        accept_signal,
                                        ticket,
                                        timestamp,
                                        security_level,
                                    )?;
                                    return Ok(PrimaryProcessorResult::ReplyToSender(packet));
                                } else {
                                    log::trace!(target: "citadel", "Simultaneous connect detected client-side: {session_cid} deferring to {peer_cid} (lower CID)");
                                    // Higher CID defers: the lower CID auto-accepts our dial, and
                                    // the link that makes answers the peer's dial (its channel
                                    // takes over that dial's attempt). That accept reaches the
                                    // server after the peer's dial (one ordered stream), so the
                                    // server consumes the pair's postings with it. Declining
                                    // here would end the peer's dial under that link.
                                    return Ok(PrimaryProcessorResult::Void);
                                }
                            }
                            // Not simultaneous connect - fall through to forward to kernel
                        }

                        PeerSignal::SignalError {
                            ticket: refused,
                            peer_connection_type,
                            ..
                        } => {
                            end_attempt_refused_by(
                                &mut inner_mut_state!(session.state_container),
                                peer_connection_type,
                                *refused,
                                session_cid,
                            );
                        }

                        PeerSignal::WebRtcSignaling {
                            peer_conn_type: ref conn,
                            ref payload,
                        } => {
                            let peer_cid = conn.get_original_session_cid();
                            let state_container = inner_state!(session.state_container);
                            if let Some(tx) =
                                state_container.webrtc_signaling_channels.get(&peer_cid)
                            {
                                let _ = tx.send(payload.clone());
                            } else {
                                log::warn!(target: "citadel", "No WebRTC signaling channel registered for peer {peer_cid}");
                            }
                            return Ok(PrimaryProcessorResult::Void);
                        }

                        _ => {}
                    }

                    log::trace!(target: "citadel", "Forwarding signal {signal:?} to kernel");

                    session
                        .kernel_tx
                        .unbounded_send(NodeResult::PeerEvent(PeerEvent {
                            event: signal,
                            ticket,
                            session_cid,
                        }))?;
                    Ok(PrimaryProcessorResult::Void)
                } else {
                    process_signal_command_as_server(
                        session,
                        signal,
                        ticket,
                        sess_ratchet,
                        header,
                        timestamp,
                        security_level,
                    )
                    .await
                }
            }

            packet_flags::cmd::aux::peer_cmd::CHANNEL => Ok(PrimaryProcessorResult::Void),

            _ => {
                log::error!(target: "citadel", "Invalid peer auxiliary command");
                Ok(PrimaryProcessorResult::Void)
            }
        }
    };

    to_concurrent_processor!(task)
}

async fn process_signal_command_as_server<R: Ratchet, T: PlatformOps>(
    sess_ref: &CitadelSession<R, T>,
    signal: PeerSignal,
    ticket: Ticket,
    sess_ratchet: R,
    header: Ref<&[u8], HdpHeader>,
    timestamp: i64,
    security_level: SecurityLevel,
) -> Result<PrimaryProcessorResult, NetworkError> {
    let session = sess_ref;
    let authenticated_cid = return_if_none!(session.session_cid.get());
    let signal = super::server::sender_binding::as_sent_by(signal, authenticated_cid);
    if let PeerSignal::SignInManagement { message, .. } = signal {
        let session_cid = return_if_none!(session.session_cid.get());
        let reply = pq_sign_in::manage::on_message(session, message).await;
        let signal = PeerSignal::SignInManagement {
            session_cid,
            message: reply,
        };
        return reply_to_sender(signal, &sess_ratchet, ticket, timestamp, security_level);
    }
    if pq_sign_in::restrict::is_recovery(session) && !pq_sign_in::restrict::admits_signal(&signal) {
        log::warn!(target: "citadel", "Refusing a signal from a recovery session");
        let session_cid = return_if_none!(session.session_cid.get());
        let refusal = PeerSignal::SignalError {
            ticket,
            error: citadel_io::error!(citadel_io::ErrorCode::PqSignInRestricted).into_string(),
            peer_connection_type: PeerConnectionType::LocalGroupPeer {
                session_cid,
                peer_cid: session_cid,
            },
        };
        return reply_to_sender(refusal, &sess_ratchet, ticket, timestamp, security_level);
    }
    match signal {
        PeerSignal::SignInManagement { .. } => Ok(PrimaryProcessorResult::Void),
        PeerSignal::Kex {
            peer_conn_type: conn,
            kex_payload: mut kep,
            sender_protocol_version,
            path,
            auth,
        } => {
            // The sender's identity's newest published revocations ride with its stage.
            use super::server::kex_revocations;
            let published = kex_revocations::published(session, authenticated_cid).await;
            let auth = kex_revocations::attach(auth, published.as_ref());
            // before just routing the signals, we also need to add socket information into intercepted stage1 and stage2 signals
            // to allow for STUN-like NAT traversal
            // this gives peer A the socket of peer B and vice versa

            let peer_nat = return_if_none!(
                session.adjacent_nat_type.clone(),
                "Adjacent NAT type not loaded"
            );
            let peer_remote_addr_visible_from_server = session.remote_peer;
            let tls_domain = return_if_none!(
                session.peer_only_connect_protocol.get(),
                "Peer only connect protocol not loaded"
            )
            .get_domain();

            let sender_nat = peer_nat.clone();
            let peer_nat_info = PeerNatInfo {
                peer_remote_addr_visible_from_server,
                peer_nat,
                tls_domain,
            };

            match &mut kep {
                KeyExchangeProcess::Stage1(_, val, _, _)
                | KeyExchangeProcess::Stage2(_, val, _) => {
                    *val = Some(peer_nat_info);
                }

                _ => {}
            }

            let target_cid = conn.get_original_target_cid();
            let path = kex_path::stamp(session.path_policy.as_ref(), path, || {
                let target = route_end(
                    &inner_state!(session.state_container).active_virtual_connections,
                    target_cid,
                )?;
                let target_nat = session.session_manager.adjacent_nat_type_of(target)?;
                Some(kex_path::pair_feasibility(&sender_nat, &target_nat))
            });

            // since this is the server, we just need to route this to the target_cid
            let sess_mgr = inner!(session.session_manager);
            // The route exists by now: the accept that forges it is relayed only afterwards
            // (`send_once_settled`), and each end sends its stages once it hears of the accept.
            let route_to = {
                let state_container = inner_state!(session.state_container);
                let route = state_container.active_virtual_connections.get(&target_cid);
                if !admits_key_exchange(&state_container.active_virtual_connections, target_cid) {
                    log::warn!(target: "citadel", "Not relaying a key exchange from {authenticated_cid} to {target_cid}: the pair has no accepted connection");
                    return Ok(PrimaryProcessorResult::Void);
                }
                // Each end has checked the other's stage once the initiator sends its last one.
                if matches!(kep, KeyExchangeProcess::Stage2(..)) {
                    if let Some(forged) = route.and_then(|route| route.forged.as_ref()) {
                        forged.complete();
                    }
                }
                // The device the accept bound this route to.
                return_if_none!(route_end(
                    &state_container.active_virtual_connections,
                    target_cid
                ))
            };
            let signal_to = PeerSignal::Kex {
                peer_conn_type: conn,
                kex_payload: kep,
                sender_protocol_version,
                path,
                auth,
            };
            if sess_ratchet.get_cid() == conn.get_original_target_cid() {
                log::error!(target: "citadel", "Error (equivalent CIDs)");
                return Ok(PrimaryProcessorResult::Void);
            }

            let res = sess_mgr.send_signal_to_peer_direct(
                DeviceTarget::One(route_to),
                move |peer_ratchet| {
                    packet_crafter::peer_cmd::craft_peer_signal(
                        peer_ratchet,
                        signal_to.clone(),
                        ticket,
                        timestamp,
                        security_level,
                    )
                },
            );

            if let Err(err) = res {
                reply_to_sender_err(
                    err,
                    &sess_ratchet,
                    ticket,
                    timestamp,
                    security_level,
                    route_to.cid,
                )
            } else {
                Ok(PrimaryProcessorResult::Void)
            }
        }

        PeerSignal::PostRegister {
            peer_conn_type,
            inviter_username: username,
            invitee_username: peer_username_opt,
            ticket_opt: _ticket_opt,
            invitee_response: peer_response,
        } => {
            // check to see if the client is connected, and if not, send to HypernodePeerLayer
            match peer_conn_type {
                PeerConnectionType::LocalGroupPeer {
                    session_cid: _session_cid,
                    peer_cid: target_cid,
                } => {
                    let session_cid = header.session_cid.get();
                    const TIMEOUT: Duration = crate::constants::PEER_POSTING_TIMEOUT;
                    // if the peer response is some, then HyperLAN Client B responded
                    if let Some(peer_response) = peer_response {
                        // the signal is going to be routed from HyperLAN Client B to HyperLAN client A (response phase)
                        super::server::post_register::handle_response_phase_post_register(
                            peer_conn_type,
                            username,
                            peer_response,
                            ticket,
                            session_cid,
                            target_cid,
                            timestamp,
                            session,
                            &sess_ratchet,
                            security_level,
                        )
                        .await
                    } else {
                        // We route the signal from alice to bob. We send directly to Bob if FCM is not specified. If FCM is being used, then will route to target's FCM credentials
                        let target_cid = if let Some(peer_username) = peer_username_opt {
                            // since user did not know the CID, but only the CID, we have to find the cid
                            // here at the server
                            session
                                .account_manager
                                .get_persistence_handler()
                                .get_cid_by_username(peer_username.as_str())
                        } else {
                            // peer knew the cid, therefore, use target_cid
                            target_cid
                        };

                        // the signal is going to be routed from HyperLAN client A to HyperLAN client B (initiation phase). No FCM
                        // NOTE: we MUST redefine peer_conn_type since it may be overwritten if only a username is given
                        let peer_conn_type = PeerConnectionType::LocalGroupPeer {
                            session_cid,
                            peer_cid: target_cid,
                        };

                        // Resolved before the peer-layer lock: holding it across a backend
                        // round-trip would serialise every pair's signalling behind this one.
                        let target_registration = session
                            .account_manager
                            .hyperlan_cid_is_registered(target_cid)
                            .await
                            .map_err(|err| err.into_string());
                        let pers = session.account_manager.get_persistence_handler().clone();
                        let mut peer_layer = session.hypernode_peer_layer.inner.write().await;
                        if let Some(ticket_new) =
                            peer_layer.check_simultaneous_register(session_cid, target_cid)
                        {
                            log::info!(target: "citadel", "Simultaneous register detected! Simulating session_cid={session_cid} sent an accept_register to target={target_cid}");
                            peer_layer.insert_mapped_ticket(session_cid, ticket_new, ticket);
                            drop(peer_layer);
                            // route signal to peer
                            let _ =
                                super::server::post_register::handle_response_phase_post_register(
                                    peer_conn_type,
                                    username.clone(),
                                    PeerResponse::Accept(Some(username)),
                                    ticket_new,
                                    session_cid,
                                    target_cid,
                                    timestamp,
                                    session,
                                    &sess_ratchet,
                                    security_level,
                                )
                                .await?;
                            super::server::post_register::tell_sender_they_are_registered(
                                session,
                                &sess_ratchet,
                                (session_cid, target_cid),
                                ticket,
                                timestamp,
                                security_level,
                            )
                            .await
                        // Read and kept under the lock: two sides asking at once must meet in their
                        // postings, whose tickets each side waits on.
                        } else if target_registration == Ok(true)
                            && standing_requests::stands(&pers, session_cid, target_cid).await?
                        {
                            drop(peer_layer);
                            super::server::post_register::accept_standing_request(
                                session,
                                &sess_ratchet,
                                username,
                                (session_cid, target_cid),
                                ticket,
                                timestamp,
                                security_level,
                            )
                            .await
                        } else {
                            // Before it is routed: its answer, which settles it, can come at once.
                            if target_registration == Ok(true) {
                                standing_requests::keep(&pers, target_cid, session_cid).await?;
                            }
                            let to_primary_stream =
                                return_if_none!(session.to_primary_stream.clone());
                            let sess_mgr = session.session_manager.clone();
                            route_signal_and_register_ticket_forwards(
                                PeerSignal::PostRegister {
                                    peer_conn_type,
                                    inviter_username: username,
                                    invitee_username: None,
                                    ticket_opt: Some(ticket),
                                    invitee_response: None,
                                },
                                TIMEOUT,
                                return_if_none!(session.session_key()),
                                target_cid,
                                timestamp,
                                ticket,
                                &to_primary_stream,
                                &sess_mgr,
                                &sess_ratchet,
                                security_level,
                                &mut peer_layer,
                                target_registration,
                            )
                            .await
                        }
                    }
                }

                PeerConnectionType::ExternalGroupPeer {
                    session_cid: _session_cid,
                    interserver_cid: _icid,
                    peer_cid: _target_cid,
                } => {
                    log::warn!(target: "citadel", "HyperWAN functionality not implemented");
                    Ok(PrimaryProcessorResult::Void)
                }
            }
        }

        PeerSignal::Deregister { peer_conn_type } => {
            // in deregistration, we send a Deregister signal to the peer (if connected)
            // then, delete the cid entry from the CNAC and save to the local FS
            match peer_conn_type {
                PeerConnectionType::LocalGroupPeer {
                    session_cid,
                    peer_cid: target_cid,
                } => {
                    let pers = session.account_manager.get_persistence_handler().clone();
                    standing_requests::settle(&pers, session_cid, target_cid).await?;
                    let mut peer_layer_lock = session.hypernode_peer_layer.inner.write().await;
                    let account_manager = session.account_manager.clone();
                    let session_manager = session.session_manager.clone();

                    let mut register_event = false;

                    let dereg_result = if peer_layer_lock
                        .take_simultaneous_deregister(session_cid, target_cid)
                        .is_some()
                    {
                        // if the other peer is simultaneously deregistering, mark as Ok(())
                        log::info!(target: "citadel", "Simultaneous deregister detected");
                        Ok(())
                    } else {
                        register_event = true;
                        account_manager
                            .get_persistence_handler()
                            .deregister_p2p_as_server(session_cid, target_cid)
                            .await
                    };

                    match dereg_result {
                        Ok(_) => {
                            if register_event {
                                log::trace!(target: "citadel", "Registering dereg event");
                                peer_layer_lock
                                    .post_deregistration(
                                        return_if_none!(session.session_key()),
                                        ticket,
                                        peer_conn_type,
                                    )
                                    .await;
                            }
                            drop(peer_layer_lock);
                            let peer_alert_signal = PeerSignal::DeregistrationSuccess {
                                peer_conn_type: peer_conn_type.reverse(),
                            };
                            if !session_manager.send_signal_to_peer(
                                DeviceTarget::AllOf(target_cid),
                                ticket,
                                peer_alert_signal,
                                timestamp,
                                security_level,
                            ) {
                                log::warn!(target: "citadel", "Unable to send packet to {target_cid} (maybe not connected)");
                            }

                            // now, send a success packet to the client
                            let success_cmd = PeerSignal::DeregistrationSuccess { peer_conn_type };
                            let rebound_packet = packet_crafter::peer_cmd::craft_peer_signal(
                                &sess_ratchet,
                                success_cmd,
                                ticket,
                                timestamp,
                                security_level,
                            )?;
                            Ok(PrimaryProcessorResult::ReplyToSender(rebound_packet))
                        }

                        Err(err) => {
                            log::error!(target: "citadel", "Unable to find peer");
                            // unable to find the peer
                            let error_signal = PeerSignal::SignalError {
                                ticket,
                                error: err.into_string(),
                                peer_connection_type: PeerConnectionType::LocalGroupPeer {
                                    session_cid,
                                    peer_cid: target_cid,
                                },
                            };
                            let error_packet = packet_crafter::peer_cmd::craft_peer_signal(
                                &sess_ratchet,
                                error_signal,
                                ticket,
                                timestamp,
                                security_level,
                            )?;
                            Ok(PrimaryProcessorResult::ReplyToSender(error_packet))
                        }
                    }
                }

                PeerConnectionType::ExternalGroupPeer {
                    session_cid: _session_cid,
                    interserver_cid: _icid,
                    peer_cid: _target_cid,
                } => {
                    log::warn!(target: "citadel", "HyperWAN functionality not yet enabled");
                    Ok(PrimaryProcessorResult::Void)
                }
            }
        }

        PeerSignal::PostConnect {
            peer_conn_type,
            ticket_opt: _ticket_opt,
            invitee_response: peer_response,
            session_security_settings: endpoint_security_level,
            udp_mode: udp_enabled,
            session_password,
        } => {
            // A dial above this server's maximum is neither routed nor merged. An answer is
            // relayed as it stands: the dialler, the side that builds from it, checks it.
            if let (true, Err(above)) = (
                peer_response.is_none(),
                session
                    .max_security_level
                    .check(endpoint_security_level.security_level),
            ) {
                log::warn!(target: "citadel", "Refusing a connect signal: {above}");
                let refusal = PeerSignal::SignalError {
                    ticket,
                    error: above_maximum_error(above),
                    peer_connection_type: peer_conn_type,
                };
                return reply_to_sender(refusal, &sess_ratchet, ticket, timestamp, security_level);
            }
            match peer_conn_type {
                PeerConnectionType::LocalGroupPeer {
                    session_cid,
                    peer_cid: target_cid,
                } => {
                    // Server-side pending-connect TTL: just after the dialler's own wait
                    // (`P2P_CONNECT_TIMEOUT`), past which a posting can only ever mis-route a
                    // future handshake.
                    const TIMEOUT: Duration = citadel_types::proto::timing::POSTING_TTL;
                    if let Some(peer_response) = peer_response {
                        super::server::post_connect::handle_response_phase_post_connect(
                            peer_conn_type,
                            ticket,
                            peer_response,
                            endpoint_security_level,
                            udp_enabled,
                            session_cid,
                            target_cid,
                            timestamp,
                            sess_ref,
                            &sess_ratchet,
                            security_level,
                        )
                        .await
                    } else {
                        // the signal is going to be routed from HyperLAN client A to HyperLAN client B (initiation phase)
                        let to_primary_stream = return_if_none!(session.to_primary_stream.clone());
                        let sess_mgr = session.session_manager.clone();
                        // Resolved before the peer-layer lock (see PostRegister).
                        let target_registration = session
                            .account_manager
                            .hyperlan_cid_is_registered(target_cid)
                            .await
                            .map_err(|err| err.into_string());
                        let peer_layer_arc = session.hypernode_peer_layer.inner.clone();
                        let mut peer_layer = peer_layer_arc.write().await;
                        // Self-supersede: any pending PostConnect this sender still has for the
                        // pair is provably dead (its stream is ordered; a still-live attempt
                        // could not be followed by this new initiation). Clearing it here keeps
                        // a leaked posting from ever mis-firing `check_simultaneous_connect`
                        // for either side, without relying on a Disconnect to arrive.
                        peer_layer.remove_pending_post_connect_owned_by(session_cid, target_cid);
                        // A dial over the pair's live link is answered from that link and is
                        // never merged with a later dial (`Crossing::OverLiveLink`). Read under
                        // the peer-layer lock, beside the check-and-insert it qualifies.
                        let crossing = if admits_key_exchange(
                            &inner_state!(session.state_container).active_virtual_connections,
                            target_cid,
                        ) {
                            Crossing::OverLiveLink
                        } else {
                            Crossing::Open
                        };
                        if let Some(ticket_new) =
                            peer_layer.check_simultaneous_connect(session_cid, target_cid)
                        {
                            log::info!(target: "citadel", "Simultaneous connect detected! Simulating {session_cid} accepted {target_cid}'s dial on {ticket_new} (its own dial: {ticket})");
                            // Neither agent was asked to accept: both dialled. The link takes
                            // the stronger offer, not whichever was processed second.
                            let first_offer = peer_layer
                                .pending_connect_offer(target_cid, ticket_new)
                                .ok_or_else(|| {
                                    NetworkError::msg(format!(
                                        "Simultaneous connect matched posting {ticket_new} of {target_cid}, which holds no PostConnect offer"
                                    ))
                                })?;
                            let merged_settings =
                                stronger_offer(first_offer, endpoint_security_level);
                            peer_layer.insert_mapped_ticket(session_cid, ticket_new, ticket);
                            // NOTE: Packet will rebound to sender, then, sender will locally send
                            // packet to the peer who first attempted a connect request
                            drop(peer_layer);
                            let _ =
                                super::server::post_connect::handle_response_phase_post_connect(
                                    peer_conn_type,
                                    ticket_new,
                                    PeerResponse::Accept(None),
                                    merged_settings,
                                    udp_enabled,
                                    session_cid,
                                    target_cid,
                                    timestamp,
                                    sess_ref,
                                    &sess_ratchet,
                                    security_level,
                                )
                                .await?;
                            Ok(PrimaryProcessorResult::Void)
                        } else {
                            // Keep the lock held to ensure atomic check-and-insert for simultaneous connect detection.
                            // This prevents a race where two PostConnects slip through before either is registered.
                            route_signal_and_register_ticket_forwards_with_lock(
                                &mut peer_layer,
                                target_registration,
                                PeerSignal::PostConnect {
                                    peer_conn_type,
                                    ticket_opt: Some(ticket),
                                    invitee_response: None,
                                    session_security_settings: endpoint_security_level,
                                    udp_mode: udp_enabled,
                                    session_password,
                                },
                                TIMEOUT,
                                crossing,
                                return_if_none!(session.session_key()),
                                target_cid,
                                timestamp,
                                ticket,
                                &to_primary_stream,
                                &sess_mgr,
                                &sess_ratchet,
                                security_level,
                            )
                            .await
                        }
                    }
                }

                PeerConnectionType::ExternalGroupPeer {
                    session_cid: _session_cid,
                    interserver_cid: _icid,
                    peer_cid: _target_cid,
                } => {
                    log::error!(target: "citadel", "HyperWAN functionality not implemented");
                    Ok(PrimaryProcessorResult::Void)
                }
            }
        }

        PeerSignal::Disconnect {
            peer_conn_type,
            disconnect_response: resp,
            disconnect_token,
            reason,
        } => {
            match peer_conn_type {
                PeerConnectionType::LocalGroupPeer {
                    session_cid,
                    peer_cid: target_cid,
                } => {
                    // NOTE (CI reconnect-wedge): this arm must NOT purge pending PostConnect
                    // postings. Disconnect signals include asynchronous channel-drop cleanup whose
                    // wire order relative to a client's next connect request is NOT guaranteed
                    // (drop-signals ride `try_send` into the request queue) — a late straggler
                    // purging here deleted the routing anchor of an in-flight reconnect handshake
                    // (observed live: [peer-layer purge of a fresh posting] followed by the
                    // simulate-accept failing with "Tracked posting does not exist"). Stale-posting
                    // hygiene is handled where no ordering assumptions are needed:
                    //  - establishment supersede (route_signal_response_primary consumes the
                    //    accept and atomically purges the pair's leftover postings), and
                    //  - sender self-supersede on each new PostConnect initiation,
                    //  - a dial made over the pair's live route is never merged with a later
                    //    dial (`Crossing::OverLiveLink`): that marks, at the dial's own
                    //    processing, exactly the postings a purge here would have targeted,
                    //    with no ordering assumption, and a fresh reconnect posting made after
                    //    the route ended stays mergeable (R-DIAL's crossed redials),
                    //  - a receiver's decline (or refusal) consumes the dial it answers, and
                    //  - the posting TTL (`timing::POSTING_TTL`).
                    let mut state_container = inner_mut_state!(session.state_container);
                    state_container.remove_udp_channel(target_cid);
                    // Mark vconn inactive but do NOT remove from HashMap.
                    // Same rationale as client-side handler: removal races
                    // with concurrent packet processing/proxying.
                    if let Some(vconn) = state_container.active_virtual_connections.get(&target_cid)
                    {
                        vconn.is_active.store(false, Ordering::SeqCst);
                        log::info!(target: "citadel", "[Peer Vconn @ Server] {session_cid} disconnected from {target_cid} ({disconnect_token:?}); marking virtual connection inactive");
                        let resp = Some(resp.unwrap_or(PeerResponse::Disconnected(format!(
                            "Peer {session_cid} closed the virtual connection to {target_cid}"
                        ))));

                        let signal_to_peer = PeerSignal::Disconnect {
                            peer_conn_type: PeerConnectionType::LocalGroupPeer {
                                session_cid,
                                peer_cid: target_cid,
                            },
                            disconnect_response: resp,
                            // The connection the sender ended, so the peer can tell it from
                            // one that has since replaced it.
                            disconnect_token,
                            // This signal is rebuilt, not relayed: a field not copied here
                            // never reaches the peer (`DisconnectReason`).
                            reason,
                        };

                        // now, remove the route's other end's v_conn to `session_cid`
                        let peer =
                            route_end(&state_container.active_virtual_connections, target_cid);
                        drop(state_container);
                        let Some(peer) = peer else {
                            return Ok(PrimaryProcessorResult::Void);
                        };
                        let _ = session.session_manager.disconnect_virtual_conn(
                            session_cid,
                            peer,
                            move |peer_ratchet| {
                                // send signal to peer
                                packet_crafter::peer_cmd::craft_peer_signal(
                                    peer_ratchet,
                                    signal_to_peer,
                                    ticket,
                                    timestamp,
                                    security_level,
                                )
                            },
                        );
                    }

                    // Regardless, always rebound a D/C signal
                    let rebound_signal = PeerSignal::Disconnect {
                        peer_conn_type: PeerConnectionType::LocalGroupPeer {
                            session_cid,
                            peer_cid: target_cid,
                        },
                        disconnect_response: Some(PeerResponse::Disconnected(
                            "Server has begun disconnection".to_string(),
                        )),
                        disconnect_token,
                        reason,
                    };

                    reply_to_sender(
                        rebound_signal,
                        &sess_ratchet,
                        ticket,
                        timestamp,
                        security_level,
                    )
                }

                _ => {
                    log::error!(target: "citadel", "HyperWAN functionality not implemented");
                    Ok(PrimaryProcessorResult::Void)
                }
            }
        }

        PeerSignal::GetRegisteredPeers {
            peer_conn_type: hypernode_conn_type,
            response: _resp_opt,
            limit,
        } => {
            match hypernode_conn_type {
                ClientConnectionType::Server { session_cid: _ } => {
                    let account_manager = session.account_manager.clone();
                    let session_manager = session.session_manager.clone();

                    log::trace!(target: "citadel", "[GetRegisteredPeers] Getting list");
                    let rebound_signal = if let Some(registered_local_clients) = account_manager
                        .get_registered_impersonal_cids(limit)
                        .await?
                    {
                        // TODO: Make check_online_status check database for database mode
                        let online_status =
                            session_manager.check_online_status(&registered_local_clients);
                        let peer_info = account_manager
                            .get_peer_info_from_cids(&registered_local_clients)
                            .await;
                        let mut all_peers = Vec::new();
                        for client in registered_local_clients.iter() {
                            if let Some(info) = peer_info.get(client) {
                                all_peers.push(info.clone());
                            }
                        }
                        PeerSignal::GetRegisteredPeers {
                            peer_conn_type: hypernode_conn_type,
                            response: Some(PeerResponse::RegisteredCids(all_peers, online_status)),
                            limit,
                        }
                    } else {
                        PeerSignal::GetRegisteredPeers {
                            peer_conn_type: hypernode_conn_type,
                            response: None,
                            limit,
                        }
                    };

                    log::trace!(target: "citadel", "[GetRegisteredPeers] Done getting list");
                    reply_to_sender(
                        rebound_signal,
                        &sess_ratchet,
                        ticket,
                        timestamp,
                        security_level,
                    )
                }

                ClientConnectionType::Extended {
                    session_cid: _,
                    interserver_cid: _,
                } => {
                    log::error!(target: "citadel", "HyperWAN functionality not implemented");
                    Ok(PrimaryProcessorResult::Void)
                }
            }
        }

        PeerSignal::GetMutuals {
            v_conn_type: hypernode_conn_type,
            response: _resp_opt,
        } => match hypernode_conn_type {
            ClientConnectionType::Server { session_cid } => {
                let account_manager = session.account_manager.clone();
                let session_manager = session.session_manager.clone();

                log::trace!(target: "citadel", "[GetMutuals] Getting list");
                let rebound_signal = if let Some(mutuals) =
                    account_manager.get_hyperlan_peer_list(session_cid).await?
                {
                    let online_status = session_manager.check_online_status(&mutuals);
                    let peer_info = account_manager.get_peer_info_from_cids(&mutuals).await;
                    let mut all_peers = Vec::new();
                    for client in mutuals.iter() {
                        if let Some(info) = peer_info.get(client) {
                            all_peers.push(info.clone());
                        }
                    }
                    PeerSignal::GetMutuals {
                        v_conn_type: hypernode_conn_type,
                        response: Some(PeerResponse::RegisteredCids(all_peers, online_status)),
                    }
                } else {
                    PeerSignal::GetMutuals {
                        v_conn_type: hypernode_conn_type,
                        response: None,
                    }
                };

                log::trace!(target: "citadel", "[GetMutuals] Done getting list");
                reply_to_sender(
                    rebound_signal,
                    &sess_ratchet,
                    ticket,
                    timestamp,
                    security_level,
                )
            }

            ClientConnectionType::Extended {
                session_cid: _,
                interserver_cid: _,
            } => {
                log::error!(target: "citadel", "HyperWAN functionality not implemented");
                Ok(PrimaryProcessorResult::Void)
            }
        },

        PeerSignal::BroadcastConnected {
            session_cid: _cid,
            group_broadcast: _hypernode_conn_type,
        } => Ok(PrimaryProcessorResult::Void),

        PeerSignal::PostFileUploadRequest {
            peer_conn_type: _peer_conn_type,
            object_metadata: _file_metadata,
            ticket: _ticket,
        } => Ok(PrimaryProcessorResult::Void),

        PeerSignal::AcceptFileUploadRequest {
            peer_conn_type: _peer_conn_type,
            ticket: _ticket,
        } => Ok(PrimaryProcessorResult::Void),

        PeerSignal::SignalError {
            ticket,
            error,
            peer_connection_type,
        } => {
            // in this case, we delegate the error to the higher-level kernel to determine what to do
            let signal = PeerSignal::SignalError {
                ticket,
                error: error.clone(),
                peer_connection_type,
            };
            session
                .kernel_tx
                .unbounded_send(NodeResult::PeerEvent(PeerEvent {
                    event: signal.clone(),
                    ticket,
                    session_cid: sess_ratchet.get_cid(),
                }))?;

            let peer_cid = peer_connection_type.get_original_target_cid();
            // Only along the pair's accepted route, as for a key exchange: every refusal a peer
            // sends answers a dial or an accept, and the accept forged the route.
            let route_to = {
                let routes = &inner_state!(session.state_container).active_virtual_connections;
                admits_key_exchange(routes, peer_cid)
                    .then(|| route_end(routes, peer_cid))
                    .flatten()
            };
            let Some(route_to) = route_to else {
                log::warn!(target: "citadel", "Not relaying an error from {authenticated_cid} to {peer_cid}: the pair has no accepted connection");
                let refusal = unconsented_relay(authenticated_cid, peer_cid, ticket);
                return reply_to_sender(refusal, &sess_ratchet, ticket, timestamp, security_level);
            };
            // A refusal of the exchange the pair's routes were forged for, before one completed,
            // leaves the pair with no link and no exchange: the routes end with it, both ways.
            if end_refused_route(
                &inner_state!(session.state_container).active_virtual_connections,
                peer_cid,
                ticket,
                &error,
            ) {
                inner!(session.session_manager).end_route_back(authenticated_cid, route_to);
            }
            // If this was a simultaneous connect, we need to remap the ticket
            let mut peer_layer = session.hypernode_peer_layer.inner.write().await;
            let ticket = peer_layer
                .take_mapped_ticket(peer_cid, ticket)
                .unwrap_or(ticket);
            drop(peer_layer);
            // The refusal names the request it refuses by the receiver's own ticket, so a
            // crossed dial's refusal ends the receiver's attempt and not only its dial's wait.
            let signal = match signal {
                PeerSignal::SignalError {
                    error,
                    peer_connection_type,
                    ..
                } => PeerSignal::SignalError {
                    ticket,
                    error,
                    peer_connection_type,
                },
                other => other,
            };

            let res = inner!(session.session_manager).send_signal_to_peer_direct(
                DeviceTarget::One(route_to),
                move |peer_ratchet| {
                    packet_crafter::peer_cmd::craft_peer_signal(
                        peer_ratchet,
                        signal.clone(),
                        ticket,
                        timestamp,
                        security_level,
                    )
                },
            );

            if let Err(err) = res {
                reply_to_sender_err(
                    err,
                    &sess_ratchet,
                    ticket,
                    timestamp,
                    security_level,
                    peer_cid,
                )
            } else {
                Ok(PrimaryProcessorResult::Void)
            }
        }

        PeerSignal::SignalReceived { ticket } => {
            session
                .kernel_tx
                .unbounded_send(NodeResult::PeerEvent(PeerEvent {
                    event: signal,
                    ticket,
                    session_cid: sess_ratchet.get_cid(),
                }))?;
            Ok(PrimaryProcessorResult::Void)
        }

        PeerSignal::DeregistrationSuccess { .. } => Ok(PrimaryProcessorResult::Void),

        PeerSignal::DisconnectUDP { peer_conn_type, .. } => {
            // close this UDP channel
            inner_mut_state!(session.state_container)
                .remove_udp_channel(peer_conn_type.get_original_target_cid());
            Ok(PrimaryProcessorResult::Void)
        }

        PeerSignal::WebRtcSignaling {
            peer_conn_type: conn,
            payload,
        } => {
            // Pure relay to target peer — no NAT enrichment needed since ICE handles it.
            let peer_cid = conn.get_original_target_cid();
            let signal_to = PeerSignal::WebRtcSignaling {
                peer_conn_type: conn,
                payload,
            };
            let sess_mgr = inner!(session.session_manager);
            // Only along the pair's accepted route, as for a key exchange (and under the same lock).
            let route_to = {
                let routes = &inner_state!(session.state_container).active_virtual_connections;
                admits_key_exchange(routes, peer_cid)
                    .then(|| route_end(routes, peer_cid))
                    .flatten()
            };
            let Some(route_to) = route_to else {
                drop(sess_mgr);
                log::warn!(target: "citadel", "Not relaying WebRTC signalling from {authenticated_cid} to {peer_cid}: the pair has no accepted connection");
                let refusal = unconsented_relay(authenticated_cid, peer_cid, ticket);
                return reply_to_sender(refusal, &sess_ratchet, ticket, timestamp, security_level);
            };
            let res = sess_mgr.send_signal_to_peer_direct(
                DeviceTarget::One(route_to),
                move |peer_ratchet| {
                    packet_crafter::peer_cmd::craft_peer_signal(
                        peer_ratchet,
                        signal_to.clone(),
                        ticket,
                        timestamp,
                        security_level,
                    )
                },
            );

            if let Err(err) = res {
                reply_to_sender_err(
                    err,
                    &sess_ratchet,
                    ticket,
                    timestamp,
                    security_level,
                    peer_cid,
                )
            } else {
                Ok(PrimaryProcessorResult::Void)
            }
        }
    }
}

/// Takes the application's TURN config for this attempt: each attempt consumes its own.
fn take_turn_config<R: Ratchet, T: PlatformOps>(
    session: &CitadelSession<R, T>,
    peer_cid: u64,
) -> Option<citadel_wire::udp_traversal::turn_relay::TurnRelayConfig> {
    inner_mut_state!(session.state_container)
        .peer_turn_configs
        .remove(&peer_cid)
}

#[inline]
/// This just makes the repeated operation above cleaner. By itself does not send anything; must return the result of this closure directly
fn reply_to_sender<R: Ratchet>(
    signal: PeerSignal,
    ratchet: &R,
    ticket: Ticket,
    timestamp: i64,
    security_level: SecurityLevel,
) -> Result<PrimaryProcessorResult, NetworkError> {
    let packet = packet_crafter::peer_cmd::craft_peer_signal(
        ratchet,
        signal,
        ticket,
        timestamp,
        security_level,
    )?;
    Ok(PrimaryProcessorResult::ReplyToSender(packet))
}

fn reply_to_sender_err<E: ToString, R: Ratchet>(
    err: E,
    ratchet: &R,
    ticket: Ticket,
    timestamp: i64,
    security_level: SecurityLevel,
    peer_cid: u64,
) -> Result<PrimaryProcessorResult, NetworkError> {
    Ok(PrimaryProcessorResult::ReplyToSender(
        construct_error_signal(err, ratchet, ticket, timestamp, security_level, peer_cid)?,
    ))
}

fn construct_error_signal<E: ToString, R: Ratchet>(
    err: E,
    ratchet: &R,
    ticket: Ticket,
    timestamp: i64,
    security_level: SecurityLevel,
    peer_cid: u64,
) -> Result<Sealable, NetworkError> {
    let err_signal = PeerSignal::SignalError {
        ticket,
        error: err.to_string(),
        peer_connection_type: PeerConnectionType::LocalGroupPeer {
            session_cid: ratchet.get_cid(),
            peer_cid,
        },
    };
    packet_crafter::peer_cmd::craft_peer_signal(
        ratchet,
        err_signal,
        ticket,
        timestamp,
        security_level,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn route_signal_and_register_ticket_forwards<R: Ratchet, T: PlatformOps>(
    signal: PeerSignal,
    timeout: Duration,
    origin: SessionKey,
    target_cid: u64,
    timestamp: i64,
    ticket: Ticket,
    to_primary_stream: &OutboundPrimaryStreamSender,
    sess_mgr: &CitadelSessionManager<R, T>,
    sess_ratchet: &R,
    security_level: SecurityLevel,
    peer_layer: &mut CitadelNodePeerLayerInner<R>,
    target_registration: Result<bool, String>,
) -> Result<PrimaryProcessorResult, NetworkError> {
    let session_cid = origin.cid;
    let sess_ratchet_2 = sess_ratchet.clone();
    let to_primary_stream = to_primary_stream.clone();

    // Give the target_cid 10 seconds to respond
    let res = sess_mgr.route_signal_primary(peer_layer, target_registration, origin, target_cid, ticket, signal.clone(), move |peer_ratchet| {
        packet_crafter::peer_cmd::craft_peer_signal(peer_ratchet, signal.clone(), ticket, timestamp, security_level)
    }, timeout, Crossing::Open /* a registration, not a dial: never consulted */, move |stale_signal| {
        // on timeout, run this
        // TODO: Use latest ratchet, otherwise, may expire
        log::warn!(target: "citadel", "Running timeout closure. Sending error message to {session_cid}");
        match packet_crafter::peer_cmd::craft_peer_signal(&sess_ratchet_2, stale_signal, ticket, timestamp, security_level) {
            Ok(error_packet) => {
                let _ = to_primary_stream.send_sealable(error_packet);
            }
            Err(err) => log::warn!(target: "citadel", "Unable to craft the timeout notice for {session_cid}: {err}"),
        }
    }).await;

    // Then, we tell the session_cid's node that we have handled the message. However, the peer has yet to respond
    if let Err(err) = res {
        reply_to_sender_err(
            err,
            sess_ratchet,
            ticket,
            timestamp,
            security_level,
            target_cid,
        )
    } else {
        Ok(PrimaryProcessorResult::Void)
    }
}

/// Routes a signal to a peer and registers a tracked posting for the ticket.
/// Accepts an already-held write lock guard to ensure atomic check-and-insert
/// for simultaneous connect detection. This prevents a race where two PostConnects
/// slip through before either is registered in the peer_layer.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn route_signal_and_register_ticket_forwards_with_lock<
    R: Ratchet,
    T: PlatformOps,
>(
    peer_layer: &mut CitadelNodePeerLayerInner<R>,
    target_registration: Result<bool, String>,
    signal: PeerSignal,
    timeout: Duration,
    crossing: Crossing,
    origin: SessionKey,
    target_cid: u64,
    timestamp: i64,
    ticket: Ticket,
    to_primary_stream: &OutboundPrimaryStreamSender,
    sess_mgr: &CitadelSessionManager<R, T>,
    sess_ratchet: &R,
    security_level: SecurityLevel,
) -> Result<PrimaryProcessorResult, NetworkError> {
    let session_cid = origin.cid;
    let sess_ratchet_2 = sess_ratchet.clone();
    let to_primary_stream = to_primary_stream.clone();

    let res = sess_mgr
        .route_signal_primary(
            peer_layer,
            target_registration,
            origin,
            target_cid,
            ticket,
            signal.clone(),
            move |peer_ratchet| {
                packet_crafter::peer_cmd::craft_peer_signal(
                    peer_ratchet,
                    signal.clone(),
                    ticket,
                    timestamp,
                    security_level,
                )
            },
            timeout,
            crossing,
            move |stale_signal| {
                log::warn!(target: "citadel", "Running timeout closure. Sending error message to {session_cid}");
                match packet_crafter::peer_cmd::craft_peer_signal(
                    &sess_ratchet_2,
                    stale_signal,
                    ticket,
                    timestamp,
                    security_level,
                ) {
                    Ok(error_packet) => {
                        let _ = to_primary_stream.send_sealable(error_packet);
                    }
                    Err(err) => {
                        log::warn!(target: "citadel", "Unable to craft the timeout notice for {session_cid}: {err}")
                    }
                }
            },
        )
        .await;

    if let Err(err) = res {
        reply_to_sender_err(
            err,
            sess_ratchet,
            ticket,
            timestamp,
            security_level,
            target_cid,
        )
    } else {
        Ok(PrimaryProcessorResult::Void)
    }
}

// returns (true, status) if the process was a success, or (false, success) otherwise
#[allow(clippy::too_many_arguments)]
pub(crate) async fn route_signal_response<R: Ratchet, T: PlatformOps>(
    signal: PeerSignal,
    session_cid: u64,
    target_cid: u64,
    timestamp: i64,
    ticket: Ticket,
    answer: Answer,
    session: CitadelSession<R, T>,
    sess_ratchet: &R,
    on_route_finished: impl FnOnce(&CitadelSession<R, T>, &CitadelSession<R, T>, PeerSignal),
    security_level: SecurityLevel,
) -> Result<PrimaryProcessorResult, NetworkError> {
    trace!(target: "citadel", "Routing signal {signal:?} | impl: {session_cid} | target: {target_cid}");
    let sess_ref = &session;

    let res = session
        .session_manager
        .route_signal_response_primary(
            session_cid,
            target_cid,
            ticket,
            answer,
            sess_ref,
            move |peer_ratchet| {
                packet_crafter::peer_cmd::craft_peer_signal(
                    peer_ratchet,
                    signal,
                    ticket,
                    timestamp,
                    security_level,
                )
            },
            move |peer_sess, original_posting| {
                // send a notification that the server forwarded the signal
                let received_signal = PeerSignal::SignalReceived { ticket };
                let ret = reply_to_sender(
                    received_signal,
                    sess_ratchet,
                    ticket,
                    timestamp,
                    security_level,
                );
                log::trace!(target: "citadel", "Running on_route_finished subroutine");
                //let mut peer_sess_ref = inner_mut!(peer_sess);
                on_route_finished(sess_ref, peer_sess, original_posting);
                ret
            },
        )
        .await;

    match res {
        Ok(ret) => ret,

        Err(err) => {
            log::warn!(target: "citadel", "Unable to route signal! {err:?}");
            reply_to_sender_err(
                err,
                sess_ratchet,
                ticket,
                timestamp,
                security_level,
                target_cid,
            )
        }
    }
}
