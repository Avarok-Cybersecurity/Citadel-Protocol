//! A dial this side made over its live link to the peer, when this side then ends that link.
//!
//! The server never merges a dial made over the pair's live link with the peer's crossing dial
//! (`Crossing::OverLiveLink`): the peer answers it from that link. When the dialler itself ends
//! the link with the dial still unanswered, nothing answers it any more. The peer, which saw it
//! over the link, does not take it for a crossing, and redials; the dialler, if it holds the
//! higher CID, defers to the lower CID's accept of a dial the lower CID never took for one. Both
//! dials then wait out the connect timeout.
//!
//! So the dial is posted again, right after the disconnect, on the same ordered stream: the
//! server then sees it with the link ended, as a crossing dial like any other, and supersedes
//! the first posting with it (same ticket). A dial this side no longer holds (answered, refused,
//! or taken over by a channel), an accept, and a dial whose exchange is under way are left alone.
//! Pure: the caller holds the state and does the sending.

use crate::proto::peer::peer_layer::{PeerConnectionType, PeerSignal};
use crate::proto::remote::Ticket;
use crate::proto::state_container::{OutgoingPeerConnectionAttempt, OverLink};

/// The dial in `attempt` to post again after this side ends link `ended` with the peer, if it
/// was made over that link and is still unanswered; its record no longer names the link.
pub(crate) fn repost_after_ending(
    attempt: Option<&mut OutgoingPeerConnectionAttempt>,
    ended: Ticket,
    exchanging: bool,
    peer_conn_type: PeerConnectionType,
) -> Option<(Ticket, PeerSignal)> {
    let attempt = attempt?;
    if attempt.accept || exchanging {
        return None;
    }
    let OverLink {
        connection_id,
        ticket_opt,
        udp_mode,
    } = attempt.over_link?;
    if connection_id != ended {
        return None;
    }
    attempt.over_link = None;
    Some((
        attempt.ticket,
        PeerSignal::PostConnect {
            peer_conn_type,
            ticket_opt,
            invitee_response: None,
            session_security_settings: attempt.session_security_settings,
            udp_mode,
            session_password: None,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::misc::session_security_settings::SessionSecuritySettingsBuilder;
    use crate::proto::peer::negotiation::displaced_accept::record;
    use citadel_types::proto::UdpMode;

    const DIAL: Ticket = Ticket(7);
    const LINK: Ticket = Ticket(11);
    const OTHER_LINK: Ticket = Ticket(12);
    const PAIR: PeerConnectionType = PeerConnectionType::LocalGroupPeer {
        session_cid: 1,
        peer_cid: 2,
    };

    fn over(link: Ticket) -> Option<OverLink> {
        Some(OverLink {
            connection_id: link,
            ticket_opt: None,
            udp_mode: UdpMode::Disabled,
        })
    }

    fn dial(over_link: Option<OverLink>, accept: bool) -> OutgoingPeerConnectionAttempt {
        let settings = SessionSecuritySettingsBuilder::default().build().unwrap();
        record(None, DIAL, settings, accept, over_link)
    }

    #[test]
    fn a_dial_over_the_ended_link_is_posted_again_once() {
        let mut attempt = dial(over(LINK), false);
        let (ticket, signal) = repost_after_ending(Some(&mut attempt), LINK, false, PAIR).unwrap();
        assert_eq!(ticket, DIAL);
        assert!(matches!(
            signal,
            PeerSignal::PostConnect {
                invitee_response: None,
                peer_conn_type: PAIR,
                ..
            }
        ));
        assert!(repost_after_ending(Some(&mut attempt), LINK, false, PAIR).is_none());
    }

    #[test]
    fn a_dial_made_with_no_link_or_over_another_is_left_alone() {
        assert!(repost_after_ending(Some(&mut dial(None, false)), LINK, false, PAIR).is_none());
        let mut over_other = dial(over(OTHER_LINK), false);
        assert!(repost_after_ending(Some(&mut over_other), LINK, false, PAIR).is_none());
        assert!(over_other.over_link.is_some());
    }

    #[test]
    fn an_accept_or_an_exchange_under_way_is_left_alone() {
        assert!(
            repost_after_ending(Some(&mut dial(over(LINK), true)), LINK, false, PAIR).is_none()
        );
        assert!(
            repost_after_ending(Some(&mut dial(over(LINK), false)), LINK, true, PAIR).is_none()
        );
        assert!(repost_after_ending(None, LINK, false, PAIR).is_none());
    }
}
