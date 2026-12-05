//! Server: what every sign-in start ends with: the challenge it was issued, or its refusal.

use super::connect::{kind, refuse};
use super::packets;
use super::state::ServerPending;
use crate::error::NetworkError;
use crate::prelude::Ticket;
use crate::proto::misc::platform_ops::PlatformOps;
use crate::proto::packet::packet_flags;
use crate::proto::packet_processor::includes::*;
use citadel_crypt::ratchets::Ratchet;
use citadel_user::auth::pq::messages::AuthChallenge;

/// Server: whether this session already began a sign-in, so another start is dropped.
pub(super) fn already_started<R: Ratchet, T: PlatformOps>(session: &CitadelSession<R, T>) -> bool {
    let state = inner_state!(session.state_container);
    let started = state.connect_state.pq.server.is_some()
        || state.connect_state.last_stage == packet_flags::cmd::aux::do_connect::SUCCESS;
    if started {
        log::warn!(target: "citadel", "Dropping a second sign-in start for one session");
    }
    started
}

/// Server: sends the challenge and keeps what STAGE0 must prove, or refuses the sign-in.
pub(super) fn answer<R: Ratchet, T: PlatformOps>(
    session: &CitadelSession<R, T>,
    ratchet: &R,
    issued: Result<(AuthChallenge, ServerPending), NetworkError>,
    now: i64,
    security_level: SecurityLevel,
    ticket: Ticket,
) -> Result<PrimaryProcessorResult, NetworkError> {
    let (challenge, pending) = match issued {
        Ok(issued) => issued,
        Err(err) => return refuse(session, ratchet, err, now, security_level, ticket),
    };
    let aux = packet_flags::cmd::aux::do_connect::AUTH_CHALLENGE;
    let packet = packets::craft(ratchet, kind(aux), &challenge, now, security_level, ticket)?;
    inner_mut_state!(session.state_container)
        .connect_state
        .pq
        .server = Some(pending);
    Ok(PrimaryProcessorResult::ReplyToSender(packet))
}
