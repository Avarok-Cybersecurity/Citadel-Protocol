//! # Connection Packet Processing
//!
//! This module implements the connection establishment protocol for Citadel.
//! It handles the secure handshake process between nodes, including authentication,
//! capability negotiation, and secure channel establishment.
//!
//! # Protocol Flow
//!
//! 1. **Stage 0**: Initial connection request
//!    - Client sends encrypted credentials
//!    - Server validates and processes request
//!    - Capability negotiation (filesystem, UDP support)
//!
//! 2. **Success Stage**:
//!    - Secure channel establishment
//!    - Virtual connection initialization
//!    - Session security settings configuration
//!    - UDP channel setup (if supported)
//!
//! # Security Features
//!
//! - Post-quantum cryptographic handshake
//! - Secure credential transmission
//! - Session-specific security settings
//! - State validation at each stage
//!
//! # Related Components
//!
//! - `PreConnectPacket`: Handles pre-connection setup
//! - `StateContainer`: Manages connection state
//! - `VirtualConnection`: Manages established connections
//! - `SessionSecuritySettings`: Configures connection security
//!

use super::includes::*;
use crate::error::NetworkError;
use crate::prelude::Ticket;
use crate::proto::misc::platform_ops::PlatformOps;
use crate::proto::node_result::{ConnectFail, ConnectSuccess, MailboxDelivery};
use crate::proto::packet_crafter::peer_cmd::C2S_IDENTITY_CID;
use crate::proto::packet_processor::peer::group_broadcast::GroupBroadcast;
use crate::proto::packet_processor::primary_group_packet::get_orientation_safe_ratchet;
use crate::proto::peer::peer_layer::MailboxTransfer;
use crate::proto::pq_sign_in;
use crate::proto::session_resume::{HeldSessionResume, ResumeToken};
use crate::proto::session_resume_store;
use citadel_crypt::ratchets::Ratchet;
use citadel_crypt::toolset::Toolset;
use citadel_io::{error, ErrorCode};
use citadel_types::auth::SessionScope;
use citadel_types::proto::ConnectMode;
use citadel_user::client_account::ClientNetworkAccount;
use citadel_user::external_services::ServicesObject;

/// This will optionally return an HdpPacket as a response if deemed necessary
#[cfg_attr(feature = "localhost-testing", tracing::instrument(
    level = "trace",
    target = "citadel",
    skip_all,
    ret,
    err,
    fields(is_server = sess_ref.is_server, src = crate::proto::packet_processor::header_cids(&packet).0, target = crate::proto::packet_processor::header_cids(&packet).1
    )
))]
pub async fn process_connect<R: Ratchet, T: PlatformOps>(
    sess_ref: &CitadelSession<R, T>,
    packet: HdpPacket,
    header_entropy_bank_vers: u32,
) -> Result<PrimaryProcessorResult, NetworkError> {
    let session = sess_ref.clone();

    let (hr, cnac) = {
        let state_container = inner_state!(session.state_container);
        if !session.is_provisional()
            && state_container.connect_state.last_stage
                != packet_flags::cmd::aux::do_connect::SUCCESS
        {
            log::error!(target: "citadel", "Connect packet received, but the system is not in a provisional state. Dropping");
            return Ok(PrimaryProcessorResult::Void);
        }

        if !state_container.pre_connect_state.success {
            log::error!(target: "citadel", "Connect packet received, but the system has not yet completed the pre-connect stage. Dropping");
            return Ok(PrimaryProcessorResult::Void);
        }

        let hr = return_if_none!(
            get_orientation_safe_ratchet(header_entropy_bank_vers, &state_container, None),
            "Could not get proper HR [connect]"
        );
        let cnac = return_if_none!(state_container.cnac.clone(), "CNAC missing");
        (hr, cnac)
    };

    let (header, payload, _, _) = packet.decompose();

    let (header, payload, ratchet) = return_if_none!(
        validation::aead::validate(hr, &header, payload),
        "Unable to validate connect packet"
    );
    let header = header.clone();
    let security_level = header.security_level.into();
    let ticket = Ticket::from(header.context_info.get());
    let adjacent_protocol_version = header.protocol_version.get();
    let time_tracker = session.time_tracker;

    let task = async move {
        let session = &session;
        match header.cmd_aux {
            // Node is Bob. Bob gets the encrypted username and password (separately encrypted)
            packet_flags::cmd::aux::do_connect::STAGE0 => {
                log::trace!(target: "citadel", "STAGE 0 CONNECT PACKET");
                // Idempotency / replay guard: STAGE0 drives the one-time connection-upgrade path
                // (init_new_c2s_virtual_connection -> upgrade_connection -> ConnectSuccess). The
                // top-level guard above intentionally lets packets through once last_stage == SUCCESS
                // (so the client can process the final status packet), but a replayed/duplicated
                // STAGE0 reaching an already-SUCCESS session would re-run that path and churn/evict
                // the live connection. Drop it here.
                {
                    let state_container = inner_state!(session.state_container);
                    if state_container.connect_state.last_stage
                        == packet_flags::cmd::aux::do_connect::SUCCESS
                    {
                        log::warn!(target: "citadel", "Dropping duplicate/replayed STAGE0 connect packet; session already reached SUCCESS");
                        return Ok(PrimaryProcessorResult::Void);
                    }
                }
                let task = {
                    let validated =
                        match pq_sign_in::admit::validate_stage0(session, &cnac, &payload).await {
                            Ok((stage0_packet, admission)) => {
                                if session.kernel_ticket.get() != ticket {
                                    const REASON: &str = "Ticket mismatch";
                                    return Ok(PrimaryProcessorResult::EndSession(REASON));
                                }
                                let presented = stage0_packet.resume_token;
                                // Fully authenticated from here on, and only from here on.
                                admit_authenticated_login(
                                    session,
                                    &cnac,
                                    ratchet.get_cid(),
                                    presented,
                                )
                                .await
                                .map(|issued| (stage0_packet, issued, admission))
                            }
                            Err(err) => Err(err),
                        };
                    match validated {
                        Ok((stage0_packet, issued_resume_token, admission)) => {
                            // Compute inexpensive values and perform checks before taking the lock
                            let local_uses_file_system = session
                                .account_manager
                                .get_backend_type()
                                .stores_streamed_objects();
                            session
                                .file_transfer_compatible
                                .set_once(local_uses_file_system && stage0_packet.uses_filesystem);
                            let cid = ratchet.get_cid();
                            let success_time = session.time_tracker.get_global_time_ns();
                            let addr = session.remote_peer;
                            let is_personal = !session.is_server;
                            let kernel_ticket = session.kernel_ticket.get();

                            // Acquire lock only for short, critical state updates; release before awaits
                            let (udp_channel_rx, channel, session_security_settings) = {
                                let mut state_container = inner_mut_state!(session.state_container);
                                state_container.connect_state.last_stage =
                                    packet_flags::cmd::aux::do_connect::SUCCESS;
                                state_container.connect_state.fail_time = None;
                                state_container.connect_state.on_connect_packet_received();
                                let udp_channel_rx = state_container
                                    .pre_connect_state
                                    .udp_channel_oneshot_tx
                                    .rx
                                    .take();
                                // A `None` here with udp_mode Enabled is the
                                // asymmetry behind an intermittent CI failure:
                                // the peer reports Some and asserts a UDP channel
                                // this side never had.
                                //
                                // `last_stage` is the discriminator, and the
                                // reason it is logged rather than the sender's
                                // shape. The gate above this handler asks only
                                // `pre_connect_state.success`, which the
                                // preconnect SUCCESS arm sets BEFORE this
                                // session's own hole punch has finished — and
                                // inbound packets are processed concurrently, so
                                // connect STAGE0 can arrive and take the receiver
                                // that `handle_success_as_receiver` has not
                                // installed yet. If that is what happens, this
                                // prints a stage that is not SUCCESS.
                                //
                                // The first version of this line logged the
                                // sender's own state at the INSTALL site instead,
                                // to catch a half-consumed pair. That state was
                                // then proved unreachable on a TCP transport —
                                // one install per session, no retransmission — so
                                // it was a warning that could never fire.
                                if state_container.udp_mode
                                    == citadel_types::prelude::UdpMode::Enabled
                                    && udp_channel_rx.is_none()
                                {
                                    log::warn!(
                                        target: "citadel",
                                        "[udp-oneshot] receiver: udp_mode=Enabled but no channel receiver at connect STAGE0 (is_server={}, preconnect last_stage={}, SUCCESS={}) — the initiator will disagree",
                                        session.is_server,
                                        state_container.pre_connect_state.last_stage,
                                        packet_flags::cmd::aux::do_preconnect::SUCCESS,
                                    );
                                }
                                if let Some(key) = &admission.session_key {
                                    pq_sign_in::mix_session_key(&mut state_container, key)?;
                                }
                                state_container.connect_state.pq.scope = admission.scope;
                                let channel = state_container.init_new_c2s_virtual_connection(
                                    &cnac,
                                    kernel_ticket,
                                    header.session_cid.get(),
                                    session,
                                    header.protocol_version.get(),
                                );
                                let session_security_settings = return_if_none!(
                                    state_container.session_security_settings,
                                    "No session security settings at connect SUCCESS"
                                );
                                (udp_channel_rx, channel, session_security_settings)
                            };

                            // Upgrade the connect BEFORE updating the CNAC
                            if !session
                                .session_manager
                                .upgrade_connection(&session.provisional_key, cid)
                            {
                                return Ok(PrimaryProcessorResult::EndSession("Unable to upgrade from a provisional to a protected connection (Server)"));
                            }

                            // register w/ peer layer, get mail in the process
                            let account_manager = session.account_manager.clone();
                            // A recovery session is given no mail, no peers and no services, and
                            // its peers are not told it is online (see `pq_sign_in::restrict`).
                            let full = admission.scope == SessionScope::Full;

                            async move {
                                let (mailbox_items, peers, post_login_object) = if full {
                                    let taken = session
                                        .session_manager
                                        .register_session_with_peer_layer(cid)
                                        .await?;
                                    let mailbox_items = taken.map(|taken| {
                                        inner_mut_state!(session.state_container)
                                            .connect_state
                                            .mail_awaiting_ack = taken.keys;
                                        taken.transfer
                                    });
                                    let peers = account_manager
                                        .get_persistence_handler()
                                        .get_hyperlan_peer_list_as_server(cid)
                                        .await?
                                        .unwrap_or_default();
                                    let post_login_object = account_manager
                                        .services_handler()
                                        .on_post_login_serverside(cid)
                                        .await?;
                                    (mailbox_items, peers, post_login_object)
                                } else {
                                    (None, Vec::new(), ServicesObject::default())
                                };

                                let success_packet =
                                    packet_crafter::do_connect::craft_final_status_packet(
                                        &ratchet,
                                        true,
                                        mailbox_items,
                                        post_login_object.clone(),
                                        session.create_welcome_message(cid),
                                        peers,
                                        success_time,
                                        security_level,
                                        session.account_manager.get_backend_type(),
                                        kernel_ticket,
                                        Some(issued_resume_token),
                                        None,
                                        session.path_policy.clone(),
                                        packet_crafter::do_connect::FinalStatusDetail {
                                            resume_grant: admission.resume_grant,
                                            code: None,
                                        },
                                    );

                                session.session_cid.set(Some(cid));
                                session.state.set(SessionState::Connected);

                                let cxn_type =
                                    VirtualConnectionType::LocalGroupServer { session_cid: cid };
                                let channel_signal = NodeResult::ConnectSuccess(ConnectSuccess {
                                    ticket: kernel_ticket,
                                    session_cid: cid,
                                    remote_addr: addr,
                                    is_personal,
                                    v_conn_type: cxn_type,
                                    services: post_login_object,
                                    welcome_message: format!("Client {cid} successfully established a connection to the local HyperNode"),
                                    channel: channel.into(),
                                    udp_rx_opt: udp_channel_rx,
                                    session_security_settings,
                                    path_policy: session.path_policy.clone(),
                                    resume: None,
                                    resume_max_lifetime_s: None,
                                });
                                // Store the signal (post-await), using a short-lived lock
                                inner_mut_state!(session.state_container)
                                    .get_endpoint_container_mut(C2S_IDENTITY_CID)?
                                    .channel_signal = Some(channel_signal);
                                Ok(PrimaryProcessorResult::ReplyToSender(success_packet))
                            }
                        }

                        Err(err) => {
                            log::error!(target: "citadel", "Error validating stage2 packet. Reason: {err}");
                            let fail_time = time_tracker.get_global_time_ns();

                            let packet = pq_sign_in::refusal::failure(
                                session,
                                &ratchet,
                                err,
                                fail_time,
                                security_level,
                                ticket,
                            );
                            session.release_provisional_slot();
                            return Ok(PrimaryProcessorResult::EndSessionAndReplyToSender(
                                packet,
                                "Login refused",
                            ));
                        }
                    }
                };

                task.await
            }

            packet_flags::cmd::aux::do_connect::AUTH_START if session.is_server => {
                pq_sign_in::connect::on_auth_start(
                    session,
                    &cnac,
                    &ratchet,
                    &payload,
                    security_level,
                    ticket,
                )
                .await
            }

            packet_flags::cmd::aux::do_connect::AUTH_CHALLENGE if !session.is_server => {
                pq_sign_in::connect::on_auth_challenge(
                    session,
                    &ratchet,
                    &payload,
                    security_level,
                    ticket,
                )
                .await
            }

            packet_flags::cmd::aux::do_connect::FAILURE => {
                log::trace!(target: "citadel", "STAGE FAILURE CONNECT PACKET");
                let kernel_ticket = session.kernel_ticket.get();

                let mut state_container = inner_mut_state!(session.state_container);
                if let Some(payload) =
                    validation::do_connect::validate_final_status_packet(&payload)
                {
                    let message = String::from_utf8(payload.message.to_vec())
                        .unwrap_or_else(|_| "Invalid UTF-8 message".to_string());
                    log::error!(target: "citadel", "The server refused to login the user. Reason: {}", message);
                    let cid = ratchet.get_cid();
                    state_container.connect_state.on_fail();
                    drop(state_container);

                    session.session_cid.set(None);
                    session.state.set(SessionState::NeedsConnect);
                    session.disable_dc_signal();

                    session.fail_connect(ConnectFail {
                        ticket: kernel_ticket,
                        cid_opt: Some(cid),
                        error_message: message,
                        admission_challenge: payload.admission_challenge,
                        error_code: payload.code,
                    })?;
                    Ok(PrimaryProcessorResult::EndSession(
                        "Failed connecting. Try again",
                    ))
                } else {
                    trace!(target: "citadel", "An invalid FAILURE packet was received; dropping due to invalid signature");
                    Ok(PrimaryProcessorResult::Void)
                }
            }

            // Node is finally Alice. The login either failed or succeeded
            packet_flags::cmd::aux::do_connect::SUCCESS => {
                log::trace!(target: "citadel", "STAGE SUCCESS CONNECT PACKET");

                let task = {
                    // Compute compatibility outside of lock
                    let remote_uses_filesystem = header.group.get() != 0;
                    let local_uses_file_system = session
                        .account_manager
                        .get_backend_type()
                        .stores_streamed_objects();
                    session
                        .file_transfer_compatible
                        .set_once(local_uses_file_system && remote_uses_filesystem);

                    let mut state_container = inner_mut_state!(session.state_container);
                    let last_stage = state_container.connect_state.last_stage;

                    if last_stage == packet_flags::cmd::aux::do_connect::STAGE1 {
                        if let Some(payload) =
                            validation::do_connect::validate_final_status_packet(&payload)
                        {
                            let cnac = cnac.clone();
                            let message = String::from_utf8(payload.message.to_vec())
                                .unwrap_or_else(|_| String::from("Invalid message"));
                            let kernel_ticket = session.kernel_ticket.get();
                            let cid = ratchet.get_cid();

                            state_container.connect_state.on_success();
                            state_container.connect_state.on_connect_packet_received();

                            let use_ka = state_container.keep_alive_timeout_ns != 0;
                            let connect_mode = return_if_none!(
                                state_container.connect_state.connect_mode,
                                "Unable to load connect mode"
                            );
                            let udp_channel_rx = state_container
                                .pre_connect_state
                                .udp_channel_oneshot_tx
                                .rx
                                .take();
                            if state_container.udp_mode == citadel_types::prelude::UdpMode::Enabled
                                && udp_channel_rx.is_none()
                            {
                                log::warn!(target: "citadel", "[udp-oneshot] initiator: udp_mode=Enabled but no channel receiver at connect SUCCESS");
                            }

                            if let Some(key) = state_container.connect_state.pq.session_key.take() {
                                pq_sign_in::mix_session_key(&mut state_container, &key)?;
                            }
                            let channel = state_container.init_new_c2s_virtual_connection(
                                &cnac,
                                kernel_ticket,
                                header.session_cid.get(),
                                session,
                                adjacent_protocol_version,
                            );
                            let session_security_settings = return_if_none!(
                                state_container.session_security_settings,
                                "No session security settings at connect SUCCESS"
                            );
                            std::mem::drop(state_container);

                            session.session_cid.set(Some(cid)); // This makes is_provisional equal to false

                            let addr = session.remote_peer;
                            let is_personal = !session.is_server;

                            // Upgrade the connect BEFORE updating the CNAC
                            if !session
                                .session_manager
                                .upgrade_connection(&session.provisional_key, cid)
                            {
                                return Ok(PrimaryProcessorResult::EndSession("Unable to upgrade from a provisional to a protected connection (Client)"));
                            }

                            log::trace!(target: "citadel", "The login to the server was a success. Welcome Message: {}", message);
                            session
                                .session_manager
                                .on_connect_success_resume_token(cid, payload.resume_token);

                            let (resume, resume_max_lifetime_s) = {
                                let mut state = inner_mut_state!(session.state_container);
                                let resume = &mut state.connect_state.pq.resume;
                                (
                                    resume.granted(cid, payload.resume_grant),
                                    resume.max_lifetime_s,
                                )
                            };
                            let post_login_object = payload.post_login_object.clone();
                            //session.post_quantum = pqc;
                            let cxn_type =
                                VirtualConnectionType::LocalGroupServer { session_cid: cid };
                            let peers = payload.peers;

                            let timestamp = session.time_tracker.get_global_time_ns();

                            let persistence_handler =
                                session.account_manager.get_persistence_handler().clone();
                            //session.session_manager.clear_provisional_tracker(session.kernel_ticket);
                            session.state.set(SessionState::Connected);

                            let success_ack = packet_crafter::do_connect::craft_success_ack(
                                &ratchet,
                                timestamp,
                                security_level,
                                ticket,
                            );
                            session.send_to_primary_stream(None, success_ack)?;

                            session.send_to_kernel(NodeResult::ConnectSuccess(ConnectSuccess {
                                ticket: kernel_ticket,
                                session_cid: cid,
                                remote_addr: addr,
                                is_personal,
                                v_conn_type: cxn_type,
                                services: payload.post_login_object,
                                welcome_message: message,
                                channel: channel.into(),
                                udp_rx_opt: udp_channel_rx,
                                session_security_settings,
                                path_policy: payload.path_policy,
                                resume,
                                resume_max_lifetime_s,
                            }))?;
                            // A recovery session leaves the account's local peer list alone: the
                            // server sends it none.
                            let full = inner_state!(session.state_container).connect_state.pq.scope
                                == SessionScope::Full;
                            //finally, if there are any mailbox items, send them to the kernel for processing
                            // Mail repeated because the server never saw this node confirm an
                            // earlier login is not handed over twice (`mail_delivered`).
                            if let Some(MailboxTransfer::Signals(signals)) = payload.mailbox {
                                let fresh = session
                                    .hypernode_peer_layer
                                    .mail_delivered
                                    .lock()
                                    .first_time(cid, signals);
                                if !fresh.is_empty() {
                                    session.send_to_kernel(NodeResult::MailboxDelivery(
                                        MailboxDelivery {
                                            session_cid: cid,
                                            ticket_opt: None,
                                            items: MailboxTransfer::from(fresh),
                                        },
                                    ))?;
                                }
                            }
                            // TODO: Clean this up to prevent multiple saves
                            async move {
                                if full {
                                    persistence_handler
                                        .synchronize_hyperlan_peer_list_as_client(&cnac, peers)
                                        .await?;
                                    post_login_object
                                        .setup_client_rtdb(&cnac)
                                        .await
                                        .map_err(|err| NetworkError::generic(err.to_string()))?;
                                }

                                if let ConnectMode::Fetch { .. } = connect_mode {
                                    log::trace!(target: "citadel", "[FETCH] complete ...");
                                    // we can end the session now. The ratchets packets have already been sent alongside the connect signal above
                                    return Ok(PrimaryProcessorResult::EndSession(
                                        "Fetch succeeded",
                                    ));
                                }

                                if use_ka {
                                    let ka = packet_crafter::keep_alive::craft_keep_alive_packet(
                                        &ratchet,
                                        timestamp,
                                        security_level,
                                    );
                                    Ok(PrimaryProcessorResult::ReplyToSender(ka))
                                } else {
                                    log::warn!(target: "citadel", "Keep-alive subsystem will not be used for this session as requested");
                                    Ok(PrimaryProcessorResult::Void)
                                }
                            }
                        } else {
                            log::error!(target: "citadel", "An invalid SUCCESS packet was received; dropping due to invalid deserialization");
                            return Ok(PrimaryProcessorResult::Void);
                        }
                    } else {
                        log::error!(target: "citadel", "An invalid SUCCESS packet was received; dropping since the last local stage was not stage 1");
                        return Ok(PrimaryProcessorResult::Void);
                    }
                };

                task.await
            }

            packet_flags::cmd::aux::do_connect::SUCCESS_ACK => {
                log::trace!(target: "citadel", "RECV SUCCESS_ACK");
                if session.is_server {
                    let signal = inner_mut_state!(session.state_container)
                        .get_endpoint_container_mut(C2S_IDENTITY_CID)?
                        .channel_signal
                        .take()
                        .ok_or(error!(ErrorCode::ConnectChannelSignalMissing))?;
                    // The client has the mail its login carried: it is no longer held.
                    let mail = std::mem::take(
                        &mut inner_mut_state!(session.state_container)
                            .connect_state
                            .mail_awaiting_ack,
                    );
                    if !mail.is_empty() {
                        let cid = session
                            .session_cid
                            .get()
                            .ok_or_else(|| error!(ErrorCode::StateImplicatedCidNotLoaded))?;
                        if let Err(err) = session
                            .hypernode_peer_layer
                            .acknowledge_mail(cid, &mail)
                            .await
                        {
                            log::error!(target: "citadel", "Confirmed mail for {cid} stays held and will be delivered again: {err}");
                        }
                    }
                    // The server's application never hears of a recovery session.
                    if !pq_sign_in::restrict::is_recovery(session) {
                        session.send_to_kernel(signal)?;
                        prompt_member_to_restore_groups(session, &ratchet, security_level).await?;
                    }
                    Ok(PrimaryProcessorResult::Void)
                } else {
                    Err(error!(ErrorCode::ConnectSuccessAckAsClient))
                }
            }

            n => {
                log::error!(target: "citadel", "Invalid auxiliary command: {n}");
                Ok(PrimaryProcessorResult::Void)
            }
        }
    };

    to_concurrent_processor!(task)
}

/// Server side, once the client has acknowledged its connect (so it is ready to process group
/// packets): ask it to rejoin every group that still lists it as a member.
///
/// Group keys live only in the member's session state, so a re-established session has none, while
/// the membership recorded here outlives the old session and the relay keeps forwarding the group's
/// ciphertext to it. Without this prompt every such message is undecryptable, and the owner is told
/// the send succeeded. The member answers with a fresh KeyPackage and the owner re-adds it, so the
/// relay sees nothing it does not see on an ordinary join.
///
/// Each prompt carries a ticket of its own, never the connect request's. The member opens the
/// restored group channel on the prompt's ticket, and its kernel delivers a result to whichever
/// listener holds that ticket: on the connect ticket, that is the connect request's listener,
/// which has already read its result and discards the channel when it is dropped.
async fn prompt_member_to_restore_groups<R: Ratchet, T: PlatformOps>(
    session: &CitadelSession<R, T>,
    ratchet: &R,
    security_level: SecurityLevel,
) -> Result<(), NetworkError> {
    let cid = session
        .session_cid
        .get()
        .ok_or_else(|| error!(ErrorCode::StateImplicatedCidNotLoaded))?;
    let peer_layer = &session.hypernode_peer_layer;
    // Groups this cid owns now (created, or succeeded to while it was away): the owner resumes or
    // re-founds each one first, and the members are prompted once it has (see `RestoreOwnership`).
    let owned = peer_layer.list_message_groups_for(cid).await;
    for key in owned {
        let Some(tree) = peer_layer.group_tree(key).await else {
            continue;
        };
        log::info!(target: "citadel", "Asking {cid} to restore its ownership of {key:?} after (re)connecting");
        let ticket = Ticket::default();
        let packet = packet_crafter::peer_cmd::craft_group_message_packet(
            ratchet,
            &GroupBroadcast::RestoreOwnership { key, tree },
            ticket,
            C2S_IDENTITY_CID,
            session.time_tracker.get_global_time_ns(),
            security_level,
        );
        // One group's packet failing to craft must not stop the others, or the connect.
        match packet {
            Ok(packet) => session.send_to_primary_stream(Some(ticket), packet)?,
            Err(err) => {
                log::warn!(target: "citadel", "Unable to ask {cid} to RestoreOwnership {key:?}: {err}")
            }
        }
    }
    let groups = peer_layer.list_message_groups_with_member(cid).await;
    for key in groups {
        let Some((tree, owner)) = peer_layer.group_tree_and_owner(key).await else {
            continue;
        };
        log::info!(target: "citadel", "Asking {cid} to restore its membership of {key:?} after (re)connecting");
        let ticket = Ticket::default();
        let packet = packet_crafter::peer_cmd::craft_group_message_packet(
            ratchet,
            &GroupBroadcast::RestoreMembership { key, tree, owner },
            ticket,
            C2S_IDENTITY_CID,
            session.time_tracker.get_global_time_ns(),
            security_level,
        );
        // One group's packet failing to craft must not stop the others, or the connect.
        match packet {
            Ok(packet) => session.send_to_primary_stream(Some(ticket), packet)?,
            Err(err) => {
                log::warn!(target: "citadel", "Unable to ask {cid} to RestoreMembership {key:?}: {err}")
            }
        }
    }
    Ok(())
}

/// Admits a login that has just passed connect STAGE0 — the static device key at SYN, the fresh
/// session key exchange, and the account credentials — into the account's session crypto.
///
/// First, a session the server still holds for the account is displaced if, and only if, the
/// client asked for it with `force_login`, or `presented` shows that session to be this same
/// client's (see
/// [`CitadelSessionManager::displace_session_for_authenticated_login`](crate::proto::session_manager::CitadelSessionManager::displace_session_for_authenticated_login)).
/// Returns the resume token issued to the admitted session.
/// Then the toolset negotiated at SYN is installed. That install is deferred to here, rather than
/// done at SYN, because the session crypto is shared with any session of the account the server
/// already holds, and a SYN on its own proves only possession of a replayable device key.
async fn admit_authenticated_login<R: Ratchet, T: PlatformOps>(
    session: &CitadelSession<R, T>,
    cnac: &ClientNetworkAccount<R, R>,
    cid: u64,
    presented: Option<ResumeToken>,
) -> Result<ResumeToken, NetworkError> {
    let (force_login, generated_ratchet) = {
        let state_container = inner_state!(session.state_container);
        let connect_mode = state_container
            .connect_state
            .connect_mode
            .ok_or_else(|| NetworkError::msg("Connect mode not loaded at connect STAGE0"))?;
        let generated_ratchet = state_container
            .pre_connect_state
            .generated_ratchet
            .clone()
            .ok_or_else(|| NetworkError::msg("Session ratchet not generated at connect STAGE0"))?;
        (connect_mode.force_login(), generated_ratchet)
    };

    session
        .session_manager
        .displace_session_for_authenticated_login(cid, force_login, presented.as_ref())
        .await
        .map_err(NetworkError::msg)?;

    cnac.on_session_init(Toolset::from((
        cnac.get_static_auxiliary_ratchet(),
        generated_ratchet,
    )));
    let issued = ResumeToken::generate();
    session
        .resume
        .set(HeldSessionResume::admitted(issued, presented));
    if pq_sign_in::admission::policy(session).is_some() {
        let pers = session.account_manager.get_persistence_handler();
        session_resume_store::on_admitted(pers, cid, &issued)
            .await
            .map_err(|err| {
                NetworkError::msg(format!("Unable to store {cid}'s resume token: {err}"))
            })?;
    }
    Ok(issued)
}
