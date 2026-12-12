//! What a server holds for an offline peer, routed to it on its behalf.
//!
//! A connect request is never held: it lives only as long as its posting's short timeout, so the
//! sender is told at once that the peer is offline instead.
//! A request to register is held until the peer next connects, and any account may ask any other.
//! A sender has one in a mailbox however often it asks, the latest, since asking again (as the app
//! does while nobody answers) is the same request. Of anything else one sender holds at most
//! [`MAX_MAILED_SIGNALS_PER_SENDER`] in one peer's mailbox.
//!
//! Mail leaves the mailbox only once its recipient confirms the login that carried it: [`take`]
//! reads it for the login, and [`acknowledge`] removes exactly what was taken when the client's
//! `SUCCESS_ACK` arrives. A server that stops in between, or a session that ends first, hands the
//! same mail over at the next login, and the client drops the repeat (`mail_delivered`). A request
//! from someone who is the peer's peer by then, or whose account is gone, is not handed over.
//!
//! Each held signal's key names its sender (`<sender cid>/<name>`), so the count needs no second
//! index. The count and the store are not one transaction: every caller routes under the peer
//! layer's write lock, which serializes them.

use crate::error::NetworkError;
use crate::proto::packet_processor::peer::group_broadcast::GroupBroadcast;
use crate::proto::peer::peer_layer::{MailboxTransfer, PeerSignal, PEER_MAILBOX_MAP};
use citadel_crypt::ratchets::Ratchet;
use citadel_io::{error, ErrorCode};
use citadel_types::proto::MessageGroupKey;
use citadel_user::backend::PersistenceHandler;
use citadel_user::serialization::SyncIO;
use uuid::Uuid;

/// The most signals one sender holds in one offline peer's mailbox: each is replayed to the peer
/// at its next login, and no sender has a use for more than a few.
pub(crate) const MAX_MAILED_SIGNALS_PER_SENDER: usize = 8;

/// What becomes of a signal routed to an offline peer.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Mailing {
    Mail,
    /// Answered now or never: the peer is offline.
    NeverMailed,
    /// The sender already holds [`MAX_MAILED_SIGNALS_PER_SENDER`] in this mailbox.
    SenderAtCap,
}

pub(crate) fn mailing(signal: &PeerSignal, held_from_sender: usize) -> Mailing {
    match signal {
        PeerSignal::PostConnect { .. } => Mailing::NeverMailed,
        _ if held_from_sender >= MAX_MAILED_SIGNALS_PER_SENDER => Mailing::SenderAtCap,
        _ => Mailing::Mail,
    }
}

/// Where `signal` from `sender_cid` is held. A request to register has one place, so a later one
/// takes the place of the one before.
fn sub_key(sender_cid: u64, signal: &PeerSignal) -> String {
    match signal {
        PeerSignal::PostRegister { .. } => format!("{sender_cid}/register"),
        _ => format!("{sender_cid}/{}", Uuid::new_v4()),
    }
}

fn is_from(sub_key: &str, sender_cid: u64) -> bool {
    sub_key
        .split_once('/')
        .is_some_and(|(sender, _)| sender.parse() == Ok(sender_cid))
}

/// Holds `signal` from `sender_cid` for the offline `target_cid`, if [`mailing`] allows it.
pub(crate) async fn mail_from<R: Ratchet>(
    pers: &PersistenceHandler<R, R>,
    target_cid: u64,
    sender_cid: u64,
    signal: PeerSignal,
) -> Result<(), NetworkError> {
    let sub_key = sub_key(sender_cid, &signal);
    let held_from_sender = pers
        .get_byte_map_values_by_key(target_cid, 0, PEER_MAILBOX_MAP)
        .await?
        .keys()
        .filter(|key| is_from(key, sender_cid) && **key != sub_key)
        .count();
    match mailing(&signal, held_from_sender) {
        Mailing::NeverMailed => Err(error!(ErrorCode::PeerConnectTargetOffline, target_cid)),
        Mailing::SenderAtCap => Err(error!(
            ErrorCode::MailboxSenderAtCap,
            sender_cid, MAX_MAILED_SIGNALS_PER_SENDER, target_cid
        )),
        Mailing::Mail => {
            let serialized = signal
                .serialize_to_vector()
                .map_err(|err| NetworkError::generic(err.into_string()))?;
            let _ = pers
                .store_byte_map_value(target_cid, 0, PEER_MAILBOX_MAP, &sub_key, serialized)
                .await?;
            Ok(())
        }
    }
}

/// Mail carried by a login, and the keys it is held under until [`acknowledge`] removes them.
#[derive(Debug)]
pub struct TakenMail {
    pub transfer: MailboxTransfer,
    pub(crate) keys: Vec<String>,
}

/// Whether `signal`, held for `cid`, is a request there is nothing left to answer.
async fn is_settled<R: Ratchet>(
    pers: &PersistenceHandler<R, R>,
    cid: u64,
    signal: &PeerSignal,
) -> Result<bool, NetworkError> {
    let PeerSignal::PostRegister { peer_conn_type, .. } = signal else {
        return Ok(false);
    };
    let asker = peer_conn_type.get_original_session_cid();
    Ok(!pers.cid_is_registered(asker).await? || pers.hyperlan_peer_exists(cid, asker).await?)
}

/// Reads, without removing, everything held for `cid`. A held value that no longer decodes, or is
/// settled, is left out of the transfer but keeps its key, so the acknowledgement removes it too.
pub(crate) async fn take<R: Ratchet>(
    pers: &PersistenceHandler<R, R>,
    cid: u64,
) -> Result<Option<TakenMail>, NetworkError> {
    let held = pers
        .get_byte_map_values_by_key(cid, 0, PEER_MAILBOX_MAP)
        .await?;
    if held.is_empty() {
        return Ok(None);
    }
    let mut keys = Vec::with_capacity(held.len());
    let mut signals = Vec::with_capacity(held.len());
    for (key, value) in held {
        match PeerSignal::deserialize_from_owned_vector(value) {
            Ok(signal) if is_settled(pers, cid, &signal).await? => {}
            Ok(signal) => signals.push(signal),
            Err(err) => {
                log::error!(target: "citadel", "Dropping undecodable mail {key} for {cid}: {err}")
            }
        }
        keys.push(key);
    }
    Ok(Some(TakenMail {
        transfer: MailboxTransfer::from(signals),
        keys,
    }))
}

/// Removes the mail [`take`] handed to `cid`'s login, once `cid` has confirmed that login.
pub(crate) async fn acknowledge<R: Ratchet>(
    pers: &PersistenceHandler<R, R>,
    cid: u64,
    keys: &[String],
) -> Result<(), NetworkError> {
    for key in keys {
        let _ = pers
            .remove_byte_map_value(cid, 0, PEER_MAILBOX_MAP, key)
            .await?;
    }
    Ok(())
}

/// Lets go of the invitations to the group `key` still held for `cid`, now that it has ended:
/// they would be read as invitations to a group that is there. Whether there was one.
pub(crate) async fn withdraw_invitation<R: Ratchet>(
    pers: &PersistenceHandler<R, R>,
    cid: u64,
    key: MessageGroupKey,
) -> Result<bool, NetworkError> {
    let held = pers
        .get_byte_map_values_by_key(cid, 0, PEER_MAILBOX_MAP)
        .await?;
    let mut withdrawn = false;
    for (sub_key, value) in held {
        let Ok(PeerSignal::BroadcastConnected {
            group_broadcast: GroupBroadcast::Invitation { key: to, .. },
            ..
        }) = PeerSignal::deserialize_from_owned_vector(value)
        else {
            continue;
        };
        if to == key {
            let _ = pers
                .remove_byte_map_value(cid, 0, PEER_MAILBOX_MAP, &sub_key)
                .await?;
            withdrawn = true;
        }
    }
    Ok(withdrawn)
}

#[cfg(all(test, not(target_family = "wasm")))]
#[path = "mailbox_tests.rs"]
pub(crate) mod tests;

#[cfg(all(test, not(target_family = "wasm")))]
#[path = "mailbox_ack_tests.rs"]
mod ack_tests;
