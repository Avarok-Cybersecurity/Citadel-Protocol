//! The server's end of a login: telling its application of the session, once the client is known
//! to hold the login's SUCCESS. The client says so with a `SUCCESS_ACK`. A client that reattaches
//! (`proto::link::reattach`) proves it as well, since its reattach is sealed under the resume
//! token only SUCCESS carried; its `SUCCESS_ACK` may have been lost with the link it was sent on,
//! and then the reattach is all the server will hear.

use super::includes::*;
use crate::error::NetworkError;
use crate::prelude::Ticket;
use crate::proto::misc::platform_ops::PlatformOps;
use crate::proto::packet_crafter::peer_cmd::C2S_IDENTITY_CID;
use crate::proto::packet_processor::peer::group_broadcast::GroupBroadcast;
use crate::proto::pq_sign_in;
use citadel_crypt::ratchets::Ratchet;
use citadel_io::{error, ErrorCode};

/// Server side: tells the application of the session and settles what the login left pending.
/// `false` if the login was concluded already.
pub(crate) async fn conclude_login<R: Ratchet, T: PlatformOps>(
    session: &CitadelSession<R, T>,
    ratchet: &R,
    security_level: SecurityLevel,
) -> Result<bool, NetworkError> {
    let signal = inner_mut_state!(session.state_container)
        .get_endpoint_container_mut(C2S_IDENTITY_CID)?
        .channel_signal
        .take();
    let Some(signal) = signal else {
        return Ok(false);
    };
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
        prompt_member_to_restore_groups(session, ratchet, security_level).await?;
    }
    Ok(true)
}

/// Server side: a reattach of `session` was admitted. Concludes its login if the client's
/// acknowledgement of it never arrived.
pub(crate) async fn conclude_on_reattach<R: Ratchet, T: PlatformOps>(
    session: &CitadelSession<R, T>,
) {
    let cid = session.session_cid.get();
    let keys = {
        let state = inner_state!(session.state_container);
        let ratchet = state
            .get_virtual_connection_crypto(C2S_IDENTITY_CID)
            .and_then(|crypto| crypto.get_ratchet(None));
        let level = state
            .session_security_settings
            .map(|settings| settings.security_level);
        ratchet.zip(level)
    };
    let Some((ratchet, security_level)) = keys else {
        log::warn!(target: "citadel", "C2S session {cid:?} reattached with no session keys to conclude its login under");
        return;
    };
    match conclude_login(session, &ratchet, security_level).await {
        Ok(true) => {
            log::info!(target: "citadel", "C2S session {cid:?}: its login's acknowledgement was lost with its link; the reattach concluded it")
        }
        Ok(false) => {}
        Err(err) => {
            log::warn!(target: "citadel", "C2S session {cid:?}: could not conclude its login on its reattach: {err}")
        }
    }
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
