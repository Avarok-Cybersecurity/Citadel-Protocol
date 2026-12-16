//! Tests of a stream's outbound queue (`proto::outbound_primary`).
#![cfg(test)]

use crate::proto::outbound_primary::*;
use crate::proto::outbound_sender::OutboundPacket;
use crate::proto::sealable::Sealable;
use bytes::BytesMut;
use futures::{FutureExt, StreamExt};

const REPLY: &[u8] = b"final reply";

fn reply() -> Sealable {
    Sealable::ready(BytesMut::from(REPLY))
}

#[citadel_io::tokio::test]
async fn what_a_packet_announces_is_settled_before_it_is_queued() {
    let (tx, mut rx) = budgeted_primary_channel(1_000, None);
    let settled = tx.send_once_settled(reply(), || {
        assert!(
            rx.0.next().now_or_never().is_none(),
            "queued before it was settled"
        );
        7
    });
    assert_eq!(settled.ok(), Some(7));
    assert!(matches!(rx.0.next().now_or_never(), Some(Some(_))));

    drop(rx);
    let refused = tx.send_once_settled(reply(), || panic!("settled for a stream that is gone"));
    assert!(refused.is_err());
}

#[citadel_io::tokio::test]
async fn a_reply_counts_as_sent_only_once_the_writer_has_flushed_it() {
    let (tx, mut rx) = budgeted_primary_channel(1_000, None);
    let mut sent = Box::pin(tx.send_and_flush(reply()));
    assert!((&mut sent).now_or_never().is_none(), "queued is not sent");

    let Some(OutboundPacket::Contiguous(packet)) = rx.0.next().await else {
        panic!("the reply was not queued first");
    };
    assert_eq!(&packet[..], REPLY);
    assert!((&mut sent).now_or_never().is_none(), "taken is not flushed");

    let Some(OutboundPacket::Flush(ack)) = rx.0.next().await else {
        panic!("no flush-barrier followed the reply");
    };
    assert!(
        (&mut sent).now_or_never().is_none(),
        "written is not flushed"
    );
    ack.send(()).unwrap();
    assert!(matches!(sent.now_or_never(), Some(Ok(()))));
}

#[citadel_io::tokio::test]
async fn a_writer_that_ends_before_flushing_does_not_hold_the_reply_wait() {
    let (tx, mut rx) = budgeted_primary_channel(1_000, None);
    let mut sent = Box::pin(tx.send_and_flush(reply()));
    assert!((&mut sent).now_or_never().is_none());
    assert!(rx.0.next().await.is_some());
    drop(rx);
    assert!(matches!(sent.now_or_never(), Some(Ok(()))));
}

#[citadel_io::tokio::test]
async fn a_reply_to_a_writer_already_gone_is_refused() {
    let (tx, rx) = budgeted_primary_channel(1_000, None);
    drop(rx);
    assert!(tx.send_and_flush(reply()).await.is_err());
}

fn file_payload(len: usize) -> (BytesMut, bytes::Bytes) {
    (
        BytesMut::from(&b"hdr"[..]),
        bytes::Bytes::from(vec![0u8; len]),
    )
}

#[citadel_io::tokio::test]
async fn a_message_queued_behind_file_payload_is_written_first() {
    let (tx, mut rx) = windowed_primary_channel(1_000_000, 1_000, None);
    for _ in 0..3 {
        let (header, payload) = file_payload(500);
        tx.send_file_payload(header, payload).unwrap();
    }
    tx.send_sealable(reply()).unwrap();
    let Some(OutboundPacket::Contiguous(first)) = rx.0.next().await else {
        panic!("a file payload packet was written before the message queued after it");
    };
    assert_eq!(&first[..], REPLY);
    for _ in 0..3 {
        assert!(matches!(
            rx.0.next().await,
            Some(OutboundPacket::Split { .. })
        ));
    }
    assert_eq!(tx.budget().map(|b| b.queued()), Some(0));
}

#[citadel_io::tokio::test]
async fn file_payload_does_not_hold_a_message_at_the_flow_window() {
    let (tx, _rx) = windowed_primary_channel(1_000_000, 1_000, None);
    let (header, payload) = file_payload(5_000);
    tx.send_file_payload(header, payload).unwrap();
    assert!(
        tx.room().now_or_never() == Some(true),
        "a message waited for file payload to drain"
    );
}

#[citadel_io::tokio::test]
async fn file_payload_still_counts_against_the_budget() {
    let (tx, mut rx) = windowed_primary_channel(1_000, 1_000, None);
    let (header, payload) = file_payload(600);
    tx.send_file_payload(header, payload).unwrap();
    let (header, payload) = file_payload(600);
    assert!(tx.send_file_payload(header, payload).is_err());
    assert!(
        rx.0.next().await.is_none(),
        "a stream past its budget went on"
    );
}
