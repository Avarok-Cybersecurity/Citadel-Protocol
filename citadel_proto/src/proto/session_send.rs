//! How a session's message sender puts a user message on its stream, and how one it cannot send
//! is reported to the kernel.

use citadel_crypt::messaging::MessengerLayerOrderedMessage;
use citadel_crypt::ratchets::ratchet_manager::RatchetMessage;
use citadel_crypt::ratchets::Ratchet;
use citadel_io::{error, ErrorCode};
use citadel_types::crypto::{SecBuffer, SecurityLevel};

use crate::error::NetworkError;
use crate::proto::misc::platform_ops::PlatformOps;
use crate::proto::node_result::NodeResult;
use crate::proto::packet_crafter::ObjectTransmitter;
use crate::proto::remote::Ticket;
use crate::proto::session::{CitadelSession, UserMessage};
use crate::proto::state_container::{StateContainerInner, VirtualConnectionType};

/// The user message `ratchet_message` carries, alone or riding a rekey, with its ticket.
pub(super) fn extract_ticket_and_payload(
    ratchet_message: &RatchetMessage<MessengerLayerOrderedMessage<UserMessage>>,
) -> Option<(Ticket, SecBuffer)> {
    match ratchet_message {
        RatchetMessage::JustMessage(MessengerLayerOrderedMessage {
            message: UserMessage { ticket, packet, .. },
            ..
        })
        | RatchetMessage::AliceToBob {
            attached_payload:
                Some(MessengerLayerOrderedMessage {
                    message: UserMessage { ticket, packet, .. },
                    ..
                }),
            ..
        } => Some((*ticket, packet.clone())),
        _ => None,
    }
}

// Send a rejection for any pending user messages
pub(super) fn reject_pending_message<R: Ratchet>(
    kernel_tx: &crate::proto::outbound_sender::UnboundedSender<NodeResult<R>>,
    ticket: Ticket,
    payload: Option<&SecBuffer>,
) {
    let _ = kernel_tx.unbounded_send(NodeResult::OutboundRequestRejected(
        crate::proto::node_result::OutboundRequestRejected {
            ticket,
            message_opt: payload.map(|p| p.as_ref().to_vec()),
        },
    ));
}

// Note: based on the virtual connection type, we must dynamically determine the preferred_primary_stream
// to forward these to.
pub(super) fn send_ratchet_message<R: Ratchet, T: PlatformOps>(
    session: &CitadelSession<R, T>,
    state_container: &StateContainerInner<R>,
    ratchet_message: RatchetMessage<MessengerLayerOrderedMessage<UserMessage>>,
    v_conn: VirtualConnectionType,
) -> Result<(), (NetworkError, Option<Ticket>, Option<SecBuffer>)> {
    // The payload is handed back on a refusal by moving it out of the message we
    // still own, never by copying it up front: a copy per message, kept only for the
    // rare refusal, was the price of every send.
    fn refuse(
        err: NetworkError,
        ratchet_message: RatchetMessage<MessengerLayerOrderedMessage<UserMessage>>,
    ) -> (NetworkError, Option<Ticket>, Option<SecBuffer>) {
        match ratchet_message {
            RatchetMessage::JustMessage(MessengerLayerOrderedMessage {
                message: UserMessage { ticket, packet, .. },
                ..
            }) => (err, Some(ticket), Some(packet)),
            _other => (err, None, None),
        }
    }

    let (attributed_ticket, ticket, security_level) = match &ratchet_message {
        RatchetMessage::JustMessage(MessengerLayerOrderedMessage {
            message:
                UserMessage {
                    ticket,
                    security_level,
                    ..
                },
            ..
        }) => (Some(*ticket), *ticket, *security_level),
        // A user message riding a rekey is sealed at its own level, as it would be
        // alone: the receiver's level floor (§5.3 C5) applies to it as well.
        RatchetMessage::AliceToBob {
            attached_payload:
                Some(MessengerLayerOrderedMessage {
                    message: UserMessage { security_level, .. },
                    ..
                }),
            ..
        } => (None, Ticket::default(), *security_level),
        _other => (None, Ticket::default(), SecurityLevel::default()),
    };

    let preferred_stream =
        if let Some(stream) = state_container.get_preferred_stream(v_conn.get_target_cid()) {
            stream
        } else {
            return Err(refuse(
                error!(ErrorCode::SessionConnectionUnavailable),
                ratchet_message,
            ));
        };
    let endpoint_container =
        if let Some(ep) = state_container.get_virtual_connection_crypto(v_conn.get_target_cid()) {
            ep
        } else {
            return Err(refuse(
                error!(ErrorCode::SessionVconnCryptoMissing),
                ratchet_message,
            ));
        };

    let ratchet = match endpoint_container.get_ratchet(None) {
        Some(r) => r,
        None => {
            log::error!(target: "citadel", "Ratchet missing for v_conn {:?}. latest_usable_version={} but toolset does not contain that version; dropping send, shutting down session if C2S, and notifying kernel", v_conn, endpoint_container.latest_usable_version());
            // If this is a C2S virtual connection, shut down the primary session to prevent further interaction
            if matches!(v_conn, VirtualConnectionType::LocalGroupServer { .. }) {
                session.shutdown();
            }
            return Err(refuse(
                error!(ErrorCode::SessionRatchetMissingForEndpoint),
                ratchet_message,
            ));
        }
    };
    // A closed stream refuses the message while it is still whole; past this point
    // it is consumed by the crafter, and only a close racing the send loses it.
    if preferred_stream.is_closed() {
        return Err(refuse(
            error!(ErrorCode::GroupHeaderTransmitFailed, "the stream is closed"),
            ratchet_message,
        ));
    }

    let negotiated = state_container
        .get_endpoint_container(v_conn.get_target_cid())
        .is_ok_and(|endpoint| endpoint.ratchet_manager.latest_epoch().is_some());
    let security_level = crate::proto::peer::negotiation::floor::seal_level(
        security_level,
        ratchet.message_ratchet_count(),
        negotiated,
    );
    let object_id = endpoint_container.get_next_object_id();
    let group_id = endpoint_container.get_and_increment_group_id();
    let time_tracker = state_container.time_tracker;

    // TODO: micro-optimize this unnecessary cloning
    ObjectTransmitter::transmit_message(
        preferred_stream.clone(),
        object_id,
        ratchet,
        ratchet_message,
        security_level,
        group_id,
        ticket,
        time_tracker,
        v_conn,
        state_container.direct_journal_for(v_conn.get_target_cid()),
    )
    .map_err(|err| (err, attributed_ticket, None))?;

    Ok(())
}
