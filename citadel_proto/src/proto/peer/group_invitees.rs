//! What the server tells the people a group's owner invited who have not answered: that they are
//! invited, and that the group ended before they did.
//!
//! One who is offline is mailed it, and finds it at their next login. Only the owner's own peers
//! are: a stranger leaves nothing in anybody's mailbox. Mail has no order, so an invitation still
//! in the mailbox when its group ends is taken back rather than followed by its end, which could
//! be read first.

use crate::proto::misc::platform_ops::PlatformOps;
use crate::proto::packet_processor::peer::group_broadcast::GroupBroadcast;
use crate::proto::peer::mailbox;
use crate::proto::remote::Ticket;
use crate::proto::session_manager::CitadelSessionManager;
use citadel_crypt::ratchets::Ratchet;
use citadel_types::crypto::SecurityLevel;
use citadel_types::proto::{GroupEndReason, MessageGroupKey};
use citadel_user::backend::PersistenceHandler;

/// A group's invitees yet to answer.
pub(crate) struct Invited {
    pub owner: u64,
    pub key: MessageGroupKey,
    pub invitees: Vec<u64>,
}

impl<R: Ratchet, T: PlatformOps> CitadelSessionManager<R, T> {
    pub(crate) async fn send_invitations(
        &self,
        invited: Invited,
        timestamp: i64,
        ticket: Ticket,
        security_level: SecurityLevel,
    ) {
        let persistence = self.invitee_mail();
        let Invited { owner, key, .. } = invited;
        let told = who_may_be_mailed(&persistence, &invited).await;
        let invitation = GroupBroadcast::Invitation { sender: owner, key };
        self.tell_invitees(told, timestamp, ticket, invitation, security_level)
            .await;
    }

    pub(crate) async fn withdraw_invitations(
        &self,
        invited: Invited,
        timestamp: i64,
        ticket: Ticket,
        security_level: SecurityLevel,
    ) {
        let persistence = self.invitee_mail();
        let key = invited.key;
        let mut told = who_may_be_mailed(&persistence, &invited).await;
        for (invitee, may_mail) in &mut told {
            match mailbox::withdraw_invitation(&persistence, *invitee, key).await {
                Ok(unread) => *may_mail &= !unread,
                Err(err) => {
                    log::warn!(target: "citadel", "{invitee} may yet read an invitation to {key:?}: {err}")
                }
            }
        }
        let ended = GroupBroadcast::Disconnected {
            key,
            reason: GroupEndReason::ClosedByOwner,
        };
        self.tell_invitees(told, timestamp, ticket, ended, security_level)
            .await;
    }

    /// Where the server keeps what it mails.
    fn invitee_mail(&self) -> PersistenceHandler<R, R> {
        inner!(self)
            .account_manager
            .get_persistence_handler()
            .clone()
    }

    /// Tells each of `invitees`; one who is offline is mailed it if the flag beside them says so.
    async fn tell_invitees(
        &self,
        invitees: Vec<(u64, bool)>,
        timestamp: i64,
        ticket: Ticket,
        signal: GroupBroadcast,
        security_level: SecurityLevel,
    ) {
        for mail_if_offline in [true, false] {
            let told = invitees
                .iter()
                .filter(|(_, may_mail)| *may_mail == mail_if_offline)
                .map(|(invitee, _)| (*invitee, true));
            if let Err(err) = self
                .deliver_positioned(
                    None,
                    timestamp,
                    ticket,
                    told,
                    mail_if_offline,
                    signal.clone(),
                    security_level,
                )
                .await
            {
                log::warn!(target: "citadel", "Not every invitee was told of {signal:?}: {err}");
            }
        }
    }
}

/// Each invitee, and whether they are the owner's peer. Nobody is, if that cannot be read.
async fn who_may_be_mailed<R: Ratchet>(
    persistence: &PersistenceHandler<R, R>,
    invited: &Invited,
) -> Vec<(u64, bool)> {
    let invitees = &invited.invitees;
    let mutual = match persistence
        .hyperlan_peers_are_mutuals(invited.owner, invitees)
        .await
    {
        Ok(mutual) => mutual,
        Err(err) => {
            log::warn!(target: "citadel", "{}'s peers were not read, so no invitee is mailed: {err}", invited.owner);
            vec![false; invitees.len()]
        }
    };
    invitees.iter().copied().zip(mutual).collect()
}
