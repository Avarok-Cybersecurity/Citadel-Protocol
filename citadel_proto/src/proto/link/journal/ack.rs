//! The journal's acknowledgement: a `KEEP_ALIVE` whose `cmd_aux` is [`LINK_ACK`] and whose
//! `context_info` is the receiver's count of frames. Sent only to an end that journals
//! (`LinkLedger::is_on`), which reads it before any other keep-alive handling; an end too old to
//! journal is never sent one.

use crate::proto::misc::platform_ops::PlatformOps;
use crate::proto::packet_crafter;
use crate::proto::packet_crafter::peer_cmd::C2S_IDENTITY_CID;
use crate::proto::session::CitadelSession;
use citadel_crypt::ratchets::Ratchet;

/// A keep-alive's `cmd_aux` for an acknowledgement; beside `server_probe`'s `PROBE` (1) and
/// `PROBE_REPLY` (2).
pub(crate) const LINK_ACK: u8 = 3;

/// Queues an acknowledgement of the first `received` frames. Before the session has its C2S
/// ratchet there is nothing to seal one with, and none is needed: the journal is bounded, and the
/// next acknowledgement covers these frames too.
pub(crate) fn send<R: Ratchet, T: PlatformOps>(session: &CitadelSession<R, T>, received: u64) {
    let state = inner_state!(session.state_container);
    let Some(security_level) = state
        .session_security_settings
        .as_ref()
        .map(|settings| settings.security_level)
    else {
        return;
    };
    let Some(ratchet) = state
        .get_virtual_connection_crypto(C2S_IDENTITY_CID)
        .and_then(|crypto| crypto.get_ratchet(None))
    else {
        return;
    };
    let Some(stream) = session.to_primary_stream.as_ref() else {
        return;
    };
    let ack = packet_crafter::keep_alive::craft_keep_alive_packet_with(
        &ratchet,
        session.time_tracker.get_global_time_ns(),
        security_level,
        LINK_ACK,
        u128::from(received),
    );
    if let Err(err) = stream.unbounded_send(ack) {
        log::trace!(target: "citadel", "Unable to queue a journal acknowledgement: {err}");
    }
}

/// The count an acknowledgement carries. A count above `u64::MAX` is no count this protocol sent.
pub(crate) fn count_of(context_info: u128) -> Option<u64> {
    u64::try_from(context_info).ok()
}
