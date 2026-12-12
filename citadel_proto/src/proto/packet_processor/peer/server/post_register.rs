//! Post-Registration Handler for Server-Side Peer Operations
//!
//! This module handles the post-registration phase of peer-to-peer communication on
//! the server side. It manages peer registration responses, HyperLAN P2P setup,
//! and registration state management between peers.
//!
//! # Features
//!
//! - Peer registration response handling
//! - HyperLAN P2P registration
//! - Username validation
//! - Signal routing
//! - Ticket management
//! - Response processing
//!
//! # Important Notes
//!
//! - Server-side operations only
//! - Handles registration declines
//! - Asynchronous registration
//! - TODO: Implement error routing
//!
//! # Related Components
//!
//! - `CitadelSession`: Session management
//! - `AccountManager`: Registration handling
//! - `PeerSignal`: Signal processing
//! - `PeerResponse`: Response types
//! - `SecurityLevel`: Security settings

use crate::error::NetworkError;
use crate::prelude::{PeerConnectionType, PeerResponse, PeerSignal};
use crate::proto::misc::platform_ops::PlatformOps;
use crate::proto::packet_crafter;
use crate::proto::packet_processor::peer::peer_cmd_packet::route_signal_response;
use crate::proto::packet_processor::PrimaryProcessorResult;
use crate::proto::peer::peer_layer::Answer;
use crate::proto::peer::peer_layer::Username;
use crate::proto::peer::standing_requests;
use crate::proto::remote::Ticket;
use crate::proto::session::CitadelSession;
use crate::proto::session_map::DeviceTarget;
use citadel_crypt::ratchets::Ratchet;
use citadel_types::crypto::SecurityLevel;

#[cfg_attr(feature = "localhost-testing", tracing::instrument(
    level = "trace",
    target = "citadel",
    skip_all,
    ret,
    err,
    fields(is_server = session.is_server, session_cid = session_cid, target_cid = target_cid)
))]
#[allow(clippy::too_many_arguments)]
pub async fn handle_response_phase_post_register<R: Ratchet, T: PlatformOps>(
    peer_conn_type: PeerConnectionType,
    username: Username,
    peer_response: PeerResponse,
    ticket: Ticket,
    session_cid: u64,
    target_cid: u64,
    timestamp: i64,
    session: &CitadelSession<R, T>,
    sess_ratchet: &R,
    security_level: SecurityLevel,
) -> Result<PrimaryProcessorResult, NetworkError> {
    let decline = matches!(&peer_response, PeerResponse::Decline);
    let pers = session.account_manager.get_persistence_handler().clone();
    standing_requests::settle(&pers, session_cid, target_cid).await?;

    route_signal_response(PeerSignal::PostRegister {
        peer_conn_type,
        inviter_username: username,
        invitee_username: None,
        ticket_opt: Some(ticket),
        invitee_response: Some(peer_response),
    }, session_cid, target_cid, timestamp, ticket, if decline { Answer::Refuses } else { Answer::Accepts }, session.clone(), sess_ratchet,
                          |this_sess, _peer_sess, _original_tracked_posting| {
                              if !decline {
                                  let account_manager = this_sess.account_manager.clone();
                                  let task = async move {
                                      if let Err(err) = account_manager.register_hyperlan_p2p_as_server(session_cid, target_cid).await {
                                          // TODO: route error
                                          log::error!(target: "citadel", "Unable to register hyperlan p2p at server: {err:?}");
                                      }
                                  };

                                  spawn!(task);
                              }
                          }, security_level).await
}

/// Connects `session_cid` with `asker`, whose request outlived its posting and which `session_cid`
/// now answers by asking back (`standing_requests`). An asker that is here is told; one that is
/// not finds its new peer in the list its next login brings.
pub(crate) async fn accept_standing_request<R: Ratchet, T: PlatformOps>(
    session: &CitadelSession<R, T>,
    sess_ratchet: &R,
    username: Username,
    (session_cid, asker): (u64, u64),
    ticket: Ticket,
    timestamp: i64,
    security_level: SecurityLevel,
) -> Result<PrimaryProcessorResult, NetworkError> {
    let account_manager = &session.account_manager;
    account_manager
        .register_hyperlan_p2p_as_server(session_cid, asker)
        .await?;
    let pers = account_manager.get_persistence_handler().clone();
    standing_requests::settle(&pers, session_cid, asker).await?;
    let accepted = PeerSignal::PostRegister {
        peer_conn_type: PeerConnectionType::LocalGroupPeer {
            session_cid,
            peer_cid: asker,
        },
        inviter_username: username.clone(),
        invitee_username: None,
        ticket_opt: Some(ticket),
        invitee_response: Some(PeerResponse::Accept(Some(username))),
    };
    let told = session.session_manager.send_signal_to_peer(
        DeviceTarget::AllOf(asker),
        ticket,
        accepted,
        timestamp,
        security_level,
    );
    log::info!(target: "citadel", "{session_cid} accepted the standing request of {asker} (told: {told})");
    tell_sender_they_are_registered(
        session,
        sess_ratchet,
        (session_cid, asker),
        ticket,
        timestamp,
        security_level,
    )
    .await
}

/// Answers `session_cid`'s own request to `target_cid` with an acceptance: the two are registered.
pub(crate) async fn tell_sender_they_are_registered<R: Ratchet, T: PlatformOps>(
    session: &CitadelSession<R, T>,
    sess_ratchet: &R,
    (session_cid, target_cid): (u64, u64),
    ticket: Ticket,
    timestamp: i64,
    security_level: SecurityLevel,
) -> Result<PrimaryProcessorResult, NetworkError> {
    let username = session
        .account_manager
        .get_username_by_cid(target_cid)
        .await?;
    let accepted = PeerSignal::PostRegister {
        // Flipped: the endpoint reads an answer as coming from the peer.
        peer_conn_type: PeerConnectionType::LocalGroupPeer {
            session_cid: target_cid,
            peer_cid: session_cid,
        },
        inviter_username: username.clone().unwrap_or_default(),
        invitee_username: username.clone(),
        ticket_opt: Some(ticket),
        invitee_response: Some(PeerResponse::Accept(username)),
    };
    let packet = packet_crafter::peer_cmd::craft_peer_signal(
        sess_ratchet,
        accepted,
        ticket,
        timestamp,
        security_level,
    )?;
    Ok(PrimaryProcessorResult::ReplyToSender(packet))
}
