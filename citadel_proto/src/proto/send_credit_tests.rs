//! A connection's sends wait on its peer (`proto::send_credit`, `OutboundBudget::room`): past the
//! credit's window a send waits for the message sender to return credit, past the stream's flow
//! window the message sender waits for the writer, and a feed that ends fails the waiting send.
#![cfg(test)]

use crate::proto::node_result::NodeResult;
use crate::proto::outbound_primary::windowed_primary_channel;
use crate::proto::outbound_sender::{channel, unbounded, OutboundPacket};
use crate::proto::send_credit::{weight, CreditedSender, SendCredit};
use crate::proto::session_unsent::forward_to_sender;
use crate::proto::session_unsent_tests::message;
use crate::proto::state_container::VirtualConnectionType;
use bytes::BytesMut;
use citadel_crypt::ratchets::stacked::StackedRatchet;
use citadel_io::tokio;
use futures::{SinkExt, StreamExt};
use std::time::Duration;

const V_CONN: VirtualConnectionType = VirtualConnectionType::LocalGroupPeer {
    session_cid: 1,
    peer_cid: 2,
};
/// Long enough that a send able to go on would have; a send that waits is the point.
const WAITS: Duration = Duration::from_millis(200);
const ENDS: Duration = Duration::from_secs(5);

#[tokio::test]
async fn a_send_past_the_credit_window_waits_until_the_sender_returns_credit() {
    let one = weight(&message(0));
    let credit = SendCredit::new(one);
    let (tx, mut hop) = tokio::sync::mpsc::unbounded_channel();
    let mut sink = CreditedSender::new(tx, credit.clone());

    sink.send(message(0)).await.expect("the first send fits");
    let mut second = Box::pin(sink.send(message(1)));
    assert!(
        tokio::time::timeout(WAITS, &mut second).await.is_err(),
        "a send past the window went on without waiting for the peer"
    );
    assert!(
        hop.try_recv().is_ok(),
        "the first message was not handed over"
    );
    credit.release(one);
    tokio::time::timeout(ENDS, second)
        .await
        .expect("returned credit did not let the waiting send go on")
        .expect("the waiting send failed");
}

#[tokio::test]
async fn a_send_waiting_for_credit_fails_once_its_hop_ends() {
    let credit = SendCredit::new(weight(&message(0)));
    let (tx, from_ratchet) = tokio::sync::mpsc::unbounded_channel();
    let mut sink = CreditedSender::new(tx, credit.clone());
    let (to_sender, _sender) = channel(16);
    let (stop, stopper) = tokio::sync::broadcast::channel(1);
    let (kernel_tx, _kernel) = unbounded::<NodeResult<StackedRatchet>>();
    let hop = tokio::spawn(forward_to_sender(
        from_ratchet,
        to_sender,
        stopper,
        kernel_tx,
        V_CONN,
        credit,
    ));

    sink.send(message(0)).await.expect("the first send fits");
    let mut waiting = Box::pin(sink.send(message(1)));
    assert!(tokio::time::timeout(WAITS, &mut waiting).await.is_err());
    stop.send(()).unwrap();
    tokio::time::timeout(ENDS, hop).await.unwrap().unwrap();
    let result = tokio::time::timeout(ENDS, waiting)
        .await
        .expect("a send waiting on a hop that ended was held forever");
    assert!(result.is_err(), "a send whose hop ended reported success");
}

fn packet(len: usize) -> BytesMut {
    BytesMut::from(&vec![0u8; len][..])
}

#[tokio::test]
async fn a_stream_past_its_flow_window_makes_the_sender_wait_for_the_writer() {
    let (tx, mut rx) = windowed_primary_channel(10_000, 1_000, None);
    for _ in 0..3 {
        tx.unbounded_send(packet(500)).unwrap();
    }
    let mut room = Box::pin(tx.room());
    assert!(
        tokio::time::timeout(WAITS, &mut room).await.is_err(),
        "a stream past its window let the sender queue more"
    );
    // The writer takes one packet: 1,000 bytes queued, within the window.
    assert!(matches!(
        rx.0.next().await,
        Some(OutboundPacket::Contiguous(_))
    ));
    assert!(tokio::time::timeout(ENDS, room).await.expect("never woke"));
}

#[tokio::test]
async fn a_sender_waiting_for_room_learns_the_stream_is_over() {
    let (tx, rx) = windowed_primary_channel(2_000, 1_000, None);
    tx.unbounded_send(packet(1_500)).unwrap();
    let mut room = Box::pin(tx.room());
    assert!(tokio::time::timeout(WAITS, &mut room).await.is_err());
    // An unpaced send takes the stream past its budget, which ends it.
    assert!(tx.unbounded_send(packet(1_000)).is_err());
    assert!(!tokio::time::timeout(ENDS, room).await.expect("never woke"));
    drop(rx);
}
