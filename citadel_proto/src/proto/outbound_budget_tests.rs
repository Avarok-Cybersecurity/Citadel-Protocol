//! Tests of a stream's outbound budget (`proto::outbound_budget`).
#![cfg(test)]

use crate::proto::outbound_budget::*;
use crate::proto::outbound_sender::budgeted_primary_channel;
use crate::proto::outbound_total::{charge_within, OutboundTotal};
use bytes::BytesMut;
use futures::{FutureExt, StreamExt};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

fn node_total(limit: usize) -> Arc<OutboundTotal> {
    Arc::new(OutboundTotal::new(limit))
}

#[test]
fn a_charge_near_the_top_of_usize_does_not_wrap_past_the_limit() {
    let queued = AtomicUsize::new(usize::MAX - 10);
    assert!(!charge_within(&queued, 100, usize::MAX));
    assert_eq!(queued.load(Ordering::Acquire), usize::MAX - 10);
    assert!(charge_within(&queued, 10, usize::MAX));
}

#[test]
fn a_budget_admits_up_to_its_limit_and_nothing_after() {
    let budget = OutboundBudget::new(10, 10);
    assert!(budget.admit(6, Class::Control));
    assert!(budget.admit(4, Class::Control));
    assert!(!budget.admit(1, Class::Control));
    budget.release(10, Class::Control);
    assert!(
        !budget.admit(1, Class::Control),
        "once exhausted, it stays exhausted"
    );
}

#[citadel_io::tokio::test]
async fn a_stream_whose_peer_stops_reading_holds_at_most_its_budget_and_then_ends() {
    let (tx, mut rx) = budgeted_primary_channel(1_000, None);
    let packet = || BytesMut::from(&[0u8; 100][..]);
    // Ten fit; the rest are refused and nothing more is queued.
    let sent = (0..10_000)
        .filter(|_| tx.unbounded_send(packet()).is_ok())
        .count();
    assert_eq!(sent, 10);
    assert_eq!(tx.budget().map(|b| b.is_exhausted()), Some(true));
    // The writer's receiver ends instead of draining a stream that is over.
    assert!(rx.0.next().await.is_none());
}

#[citadel_io::tokio::test]
async fn a_reading_peer_never_reaches_the_budget() {
    let (tx, mut rx) = budgeted_primary_channel(1_000, None);
    for _ in 0..10_000 {
        tx.unbounded_send(BytesMut::from(&[0u8; 100][..])).unwrap();
        assert!(rx.0.next().await.is_some());
    }
    assert_eq!(tx.budget().map(|b| b.queued()), Some(0));
}

#[citadel_io::tokio::test]
async fn streams_that_stop_reading_hold_at_most_the_nodes_total_together() {
    let total = node_total(2_500);
    let mut streams: Vec<_> = (0..10)
        .map(|_| budgeted_primary_channel(1_000, Some(total.clone())))
        .collect();
    let packet = || BytesMut::from(&[0u8; 100][..]);
    for (tx, _rx) in &streams {
        for _ in 0..9 {
            let _ = tx.unbounded_send(packet());
        }
    }
    // What the writers can still take is what the node holds; an ended stream yields nothing.
    let mut held = 0;
    for (_tx, rx) in &mut streams {
        while let Some(Some(packet)) = rx.0.next().now_or_never() {
            held += packet.body_len();
        }
    }
    assert!(held <= 2_500, "ten streams held {held} bytes");
    assert!(held > 0, "every stream was ended");
    assert_eq!(total.queued(), 0);
}

#[citadel_io::tokio::test]
async fn at_the_nodes_total_the_stream_holding_the_most_is_ended() {
    let total = node_total(1_000);
    let (honest, mut honest_rx) = budgeted_primary_channel(1_000, Some(total.clone()));
    let (abusive, mut abusive_rx) = budgeted_primary_channel(1_000, Some(total.clone()));
    let packet = || BytesMut::from(&[0u8; 100][..]);
    honest.unbounded_send(packet()).unwrap();
    for _ in 0..9 {
        abusive.unbounded_send(packet()).unwrap();
    }
    // The node is full; the honest stream's next send takes it past the total.
    honest
        .unbounded_send(packet())
        .expect("the stream holding the least was ended");
    assert!(abusive.unbounded_send(packet()).is_err());
    assert!(
        abusive_rx.0.next().await.is_none(),
        "the abusive stream goes on"
    );
    assert!(honest_rx.0.next().await.is_some());
    assert!(honest_rx.0.next().await.is_some());
    assert_eq!(total.queued(), 0, "the ended stream still counts");
}

#[citadel_io::tokio::test]
async fn a_stream_that_ends_returns_what_it_held_to_the_total() {
    let total = node_total(1_000);
    let (tx, rx) = budgeted_primary_channel(1_000, Some(total.clone()));
    for _ in 0..5 {
        tx.unbounded_send(BytesMut::from(&[0u8; 100][..])).unwrap();
    }
    drop(rx);
    // Refused: the writer is gone, and its charge goes back too.
    assert!(tx.unbounded_send(BytesMut::from(&[0u8; 100][..])).is_err());
    assert_eq!(
        total.queued(),
        0,
        "an ended stream still counts against the total"
    );
}
