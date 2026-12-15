//! What a session does with messages a send already accepted once they cannot leave the usual
//! way (`proto::session_unsent`): the hop hands them over on a stop, and what cannot be handed
//! over is reported to the kernel, each with its ticket and payload.
#![cfg(test)]

use crate::prelude::GroupBroadcast;
use crate::proto::node_result::{NodeResult, OutboundRequestRejected};
use crate::proto::outbound_sender::{channel, unbounded, UnboundedReceiver};
use crate::proto::remote::Ticket;
use crate::proto::send_credit::{SendCredit, SEND_CREDIT_BYTES};
use crate::proto::session::{Group, SessionRequest, UserMessage};
use crate::proto::session_unsent::{forward_to_sender, reject_unsent, report_handed_back};
use crate::proto::state_container::VirtualConnectionType;
use citadel_crypt::messaging::MessengerLayerOrderedMessage;
use citadel_crypt::ratchets::ratchet_manager::RatchetMessage;
use citadel_crypt::ratchets::stacked::StackedRatchet;
use citadel_io::tokio;
use citadel_types::crypto::{SecBuffer, SecurityLevel};
use citadel_types::proto::MessageGroupKey;
use citadel_user::serialization::SyncIO;
use std::time::Duration;

type Out = RatchetMessage<MessengerLayerOrderedMessage<UserMessage>>;
type Kernel = UnboundedReceiver<NodeResult<StackedRatchet>>;

const V_CONN: VirtualConnectionType = VirtualConnectionType::LocalGroupPeer {
    session_cid: 1,
    peer_cid: 2,
};

fn user_message(ticket: u128) -> UserMessage {
    UserMessage {
        ticket: Ticket(ticket),
        packet: SecBuffer::from(ticket.to_be_bytes().to_vec()),
        target: V_CONN,
        security_level: SecurityLevel::Standard,
        refused: false,
    }
}

/// The messenger numbers its messages itself; its wire form is the only way to set the id here.
pub(crate) fn message(ticket: u128) -> Out {
    #[derive(serde::Serialize, serde::Deserialize)]
    struct Ordered {
        id: u64,
        message: UserMessage,
    }
    let ordered = Ordered {
        id: ticket as u64,
        message: user_message(ticket),
    };
    let ordered = ordered.serialize_to_vector().unwrap();
    RatchetMessage::JustMessage(
        MessengerLayerOrderedMessage::deserialize_from_vector(&ordered).unwrap(),
    )
}

fn credit() -> std::sync::Arc<SendCredit> {
    SendCredit::new(SEND_CREDIT_BYTES)
}

fn ticket_of(request: &SessionRequest) -> Option<u128> {
    match request {
        SessionRequest::SendMessage(RatchetMessage::JustMessage(ordered)) => {
            Some(ordered.message.ticket.0)
        }
        _ => None,
    }
}

/// Every rejection the kernel has been sent so far, as (ticket, payload).
fn rejections(kernel: &mut Kernel) -> Vec<(u128, Option<Vec<u8>>)> {
    std::iter::from_fn(|| kernel.try_recv().ok())
        .map(|result| match result {
            NodeResult::OutboundRequestRejected(OutboundRequestRejected {
                ticket,
                message_opt,
            }) => (ticket.0, message_opt),
            _ => panic!("the kernel was sent something other than a rejection"),
        })
        .collect()
}

fn rejected(tickets: &[u128]) -> Vec<(u128, Option<Vec<u8>>)> {
    tickets
        .iter()
        .map(|t| (*t, Some(t.to_be_bytes().to_vec())))
        .collect()
}

#[tokio::test]
async fn a_stopped_hop_hands_over_every_message_it_holds_in_order() {
    let (to_hop, from_ratchet) = tokio::sync::mpsc::unbounded_channel();
    let (to_sender, mut sender) = channel(16);
    let (stop, stopper) = tokio::sync::broadcast::channel(1);
    let (kernel_tx, mut kernel) = unbounded();
    for ticket in 0..3 {
        to_hop.send(message(ticket)).unwrap();
    }
    stop.send(()).unwrap();
    // The ratchet manager outlives the stop: the hop must end on the stop, not on its input.
    let hop = forward_to_sender(
        from_ratchet,
        to_sender,
        stopper,
        kernel_tx,
        V_CONN,
        credit(),
    );
    tokio::time::timeout(Duration::from_secs(5), hop)
        .await
        .expect("a stopped hop did not end while its input was still open");

    let handed_over: Vec<_> = std::iter::from_fn(|| sender.try_recv().ok())
        .map(|request| ticket_of(&request))
        .collect();
    assert_eq!(handed_over, vec![Some(0), Some(1), Some(2)]);
    assert!(sender.recv().await.is_none(), "the hop kept its sender");
    assert!(rejections(&mut kernel).is_empty());
    assert!(
        to_hop.send(message(3)).is_err(),
        "a stopped hop still took new messages it would never hand over"
    );
}

#[tokio::test]
async fn a_hop_whose_sender_is_gone_reports_each_message_it_held_rejected() {
    let (to_hop, from_ratchet) = tokio::sync::mpsc::unbounded_channel();
    let (to_sender, sender) = channel(16);
    let (_stop, stopper) = tokio::sync::broadcast::channel(1);
    let (kernel_tx, mut kernel) = unbounded();
    drop(sender);
    to_hop.send(message(7)).unwrap();
    // No user message: nothing to report.
    to_hop.send(RatchetMessage::Truncate(0)).unwrap();
    to_hop.send(message(8)).unwrap();
    let hop = forward_to_sender(
        from_ratchet,
        to_sender,
        stopper,
        kernel_tx,
        V_CONN,
        credit(),
    );
    tokio::time::timeout(Duration::from_secs(5), hop)
        .await
        .expect("a hop whose sender is gone did not end");

    assert_eq!(rejections(&mut kernel), rejected(&[7, 8]));
}

#[test]
fn a_refused_group_request_is_not_reported_as_a_message() {
    let (kernel_tx, mut kernel) = unbounded::<NodeResult<StackedRatchet>>();
    let (waiting_tx, mut waiting) = tokio::sync::mpsc::unbounded_channel();
    waiting_tx.send(message(4)).unwrap();
    let group = SessionRequest::Group(Group {
        ticket: Ticket(3),
        broadcast: GroupBroadcast::End {
            key: MessageGroupKey { cid: 1, mgid: 1 },
        },
        credit: None,
    });
    reject_unsent(&kernel_tx, group, &mut waiting);

    assert_eq!(rejections(&mut kernel), rejected(&[4]));
}

#[tokio::test]
async fn a_message_handed_back_at_halt_is_reported_rejected() {
    // A single-threaded node spawns the reporting task locally.
    tokio::task::LocalSet::new()
        .run_until(handed_back_messages_are_reported())
        .await
}

async fn handed_back_messages_are_reported() {
    let (kernel_tx, mut kernel) = unbounded::<NodeResult<StackedRatchet>>();
    let handed_back = report_handed_back(kernel_tx);
    handed_back.send(user_message(5)).unwrap();
    handed_back.send(user_message(6)).unwrap();
    drop(handed_back);

    let mut seen = Vec::new();
    while seen.len() < 2 {
        let result = tokio::time::timeout(Duration::from_secs(5), kernel.recv())
            .await
            .expect("a handed-back message was never reported")
            .expect("the kernel channel closed");
        let NodeResult::OutboundRequestRejected(OutboundRequestRejected {
            ticket,
            message_opt,
        }) = result
        else {
            panic!("the kernel was sent something other than a rejection");
        };
        seen.push((ticket.0, message_opt));
    }
    assert_eq!(seen, rejected(&[5, 6]));
}
