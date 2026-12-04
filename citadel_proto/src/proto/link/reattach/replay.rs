//! What a reattach sends again: the C2S messages the other end never acknowledged.
//!
//! A stream that ends takes with it whatever was written into it and not yet read: a message, an
//! echo, or the last frame of a rekey. The receiver's ordered channel waits for every group id in
//! turn, so one lost frame stalls every message after it for the life of the session, and a lost
//! rekey frame leaves the two ends a ratchet version apart. A managed node journals each C2S
//! message until its GROUP_HEADER_ACK arrives (`StateContainerInner::c2s_journaled`); once a
//! reattach hands the session a new stream, each end queues every message still journaled onto it,
//! oldest first, sealed afresh under the current ratchet. The receiver's ordered channel drops any
//! it already delivered, so each message still arrives exactly once.

use crate::proto::misc::platform_ops::PlatformOps;
use crate::proto::packet_crafter::peer_cmd::C2S_IDENTITY_CID;
use crate::proto::session::CitadelSession;
use crate::proto::state_container::virtual_connections::resealer;
use citadel_crypt::ratchets::Ratchet;

/// Queues every unacknowledged C2S message of `session` onto its outbound stream, which a reattach
/// has just moved onto a new path. Returns how many were queued.
pub(crate) fn replay_unacknowledged<R: Ratchet, T: PlatformOps>(
    session: &CitadelSession<R, T>,
) -> usize {
    let state = inner_state!(session.state_container);
    let Some(journal) = state.direct_journal_for(C2S_IDENTITY_CID) else {
        return 0;
    };
    let (Some(stream), Ok(endpoint)) = (
        state.get_preferred_stream(C2S_IDENTITY_CID),
        state.get_endpoint_container(C2S_IDENTITY_CID),
    ) else {
        return 0;
    };
    let reseal = resealer(
        endpoint.ratchet_manager.get_ratchet(None),
        state.time_tracker,
    );
    let resent = journal.lock().replay_onto(stream, reseal);
    log::info!(target: "citadel", "C2S session {:?} re-sent {resent} unacknowledged message(s) over its reattached stream", session.session_cid.get());
    resent
}
