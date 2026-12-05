//! Whether a dropped session can be resumed, at each end of a reattach, and what each end sends
//! again once it is.
//!
//! A session resumes only when both ends can send again every frame the other lacks, and no rekey
//! round was abandoned on either while its stream was down. The server decides, from its own
//! state and what the client binds in its reattach; when it cannot resume, it refuses and ends the
//! session, and the client signs in afresh. The new login's key exchange starts both ends on the
//! same ratchet, which is how a rekey that cannot land on both ends is rolled back on both.

use crate::proto::link::reattach::{ReattachBinding, ReattachRefusal};
use crate::proto::misc::platform_ops::PlatformOps;
use crate::proto::packet_crafter::peer_cmd::C2S_IDENTITY_CID;
use crate::proto::session::CitadelSession;
use citadel_crypt::ratchets::Ratchet;

use super::LinkLedger;

/// The session's ledger, when its other end journals.
fn ledger<R: Ratchet, T: PlatformOps>(
    session: &CitadelSession<R, T>,
) -> Result<&LinkLedger, ReattachRefusal> {
    session
        .link
        .ledger()
        .filter(|ledger| ledger.is_on())
        .ok_or(ReattachRefusal::NotHeld)
}

/// How many rekey rounds the session's C2S ratchet has abandoned; `0` before it has one.
pub(crate) fn abandoned_rounds<R: Ratchet, T: PlatformOps>(session: &CitadelSession<R, T>) -> u64 {
    inner_state!(session.state_container)
        .get_endpoint_container(C2S_IDENTITY_CID)
        .map(|endpoint| endpoint.ratchet_manager.abandoned_rounds())
        .unwrap_or(0)
}

fn rekey_settled<R: Ratchet, T: PlatformOps>(
    session: &CitadelSession<R, T>,
    ledger: &LinkLedger,
) -> bool {
    ledger.rekey_settled(abandoned_rounds(session))
}

/// The other end's count needs a frame this end no longer keeps, or names frames never sent.
fn resendable(ledger: &LinkLedger, received: u64) -> Result<(), ReattachRefusal> {
    ledger.can_resend_after(received).map_err(|err| {
        log::warn!(target: "citadel", "The frames after the other end's count of {received} cannot be sent again: {err:?}");
        ReattachRefusal::JournalOverflow
    })
}

/// What a client binds in its reattach about its journal.
pub(crate) struct ClientJournal {
    pub(crate) received: u64,
    pub(crate) resend_floor: u64,
    pub(crate) sent: u64,
    pub(crate) rekey_abandoned: bool,
}

/// Client, before it seals a reattach: fences the stream that dropped, so its count is final, and
/// reports what the server needs to decide.
pub(crate) fn client_journal<R: Ratchet, T: PlatformOps>(
    session: &CitadelSession<R, T>,
) -> Result<ClientJournal, ReattachRefusal> {
    let ledger = ledger(session)?;
    let (resend_floor, sent) = ledger.resendable();
    Ok(ClientJournal {
        received: ledger.fence(),
        resend_floor,
        sent,
        rekey_abandoned: !rekey_settled(session, ledger),
    })
}

/// Client, on the server's `Reattached`: the new stream first sends every frame after the
/// server's count. The server checked that count against the client's bound journal.
pub(crate) fn client_resumes<R: Ratchet, T: PlatformOps>(
    session: &CitadelSession<R, T>,
    server_received: u64,
) -> Result<(), ReattachRefusal> {
    let ledger = ledger(session)?;
    resendable(ledger, server_received)?;
    ledger.resend_after(server_received);
    Ok(())
}

/// Server, on a reattach whose proof opened: whether the session resumes, and if so its final
/// count of frames received, which fences the stream it ran on. The new stream first sends every
/// frame after the client's count. A refusal leaves the session to be ended.
pub(crate) fn server_resumes<R: Ratchet, T: PlatformOps>(
    session: &CitadelSession<R, T>,
    binding: &ReattachBinding,
) -> Result<u64, ReattachRefusal> {
    let ledger = ledger(session)?;
    if binding.rekey_abandoned || !rekey_settled(session, ledger) {
        return Err(ReattachRefusal::RekeyAbandoned);
    }
    resendable(ledger, binding.received)?;
    let received = ledger.fence();
    if !(binding.resend_floor..=binding.sent).contains(&received) {
        log::warn!(target: "citadel", "The client cannot send again what follows this server's count of {received} (it can after {}..={})", binding.resend_floor, binding.sent);
        return Err(ReattachRefusal::JournalOverflow);
    }
    ledger.resend_after(binding.received);
    Ok(received)
}

/// Whether a refusal means the session cannot carry on whole, so the server ends it: the client
/// then signs in afresh, and a held session would refuse that sign-in.
pub(crate) fn ends_the_session(reason: ReattachRefusal) -> bool {
    matches!(
        reason,
        ReattachRefusal::JournalOverflow | ReattachRefusal::RekeyAbandoned
    )
}
