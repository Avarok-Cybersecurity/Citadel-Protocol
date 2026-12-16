//! A transfer's acks leave in order and only once every group ahead of them is with the backend;
//! a sender running past its acks is refused; the feeding ends with the store. Time is tokio's
//! paused clock, so "nothing arrived" means nothing could, not that a timer ran out first.

use super::*;
use crate::proto::outbound_sender::{unbounded, OutboundPacket, UnboundedReceiver};
use crate::proto::sealable::Sealable;
use bytes::BytesMut;
use citadel_io::tokio;
use std::time::Duration;

fn ack(tag: u8) -> Sealable {
    Sealable::ready(BytesMut::from(&[tag][..]))
}

fn group(tag: u8) -> Vec<u8> {
    vec![tag; 4]
}

/// A feed whose backend holds one group, as in production, and the stream its acks leave on.
fn one_group_feed() -> (
    BackendFeed,
    BackendFeeder,
    ObjectGroups,
    UnboundedReceiver<OutboundPacket>,
) {
    let (acks, acks_rx) = unbounded();
    let (feed, feeder, groups) = backend_feed(acks.into(), BACKEND_QUEUE_GROUPS);
    (feed, feeder, groups, acks_rx)
}

/// The tag of the next ack out, or `None` if none leaves while everything else is idle (or the
/// stream closed).
async fn next_ack(acks: &mut UnboundedReceiver<OutboundPacket>) -> Option<u8> {
    match tokio::time::timeout(Duration::from_secs(1), acks.recv()).await {
        Ok(Some(OutboundPacket::Contiguous(ack))) => Some(ack[0]),
        Ok(Some(_)) => panic!("not an ack"),
        Ok(None) | Err(_) => None,
    }
}

#[tokio::test(start_paused = true)]
async fn an_ack_waits_until_every_group_before_it_is_with_the_backend() {
    let (feed, feeder, mut groups, mut acks) = one_group_feed();
    feed.ack(ack(0)).unwrap();
    feed.group(group(1), Some(ack(1))).unwrap();
    feed.group(group(2), Some(ack(2))).unwrap();
    feed.ack(ack(3)).unwrap();
    let feeding = tokio::spawn(feeder.run());

    // Group 1 fits the backend's queue; group 2 waits for room, and every ack after it waits.
    assert_eq!(next_ack(&mut acks).await, Some(0));
    assert_eq!(next_ack(&mut acks).await, Some(1));
    assert_eq!(
        next_ack(&mut acks).await,
        None,
        "an ack left before its group was taken"
    );

    assert_eq!(groups.recv().await, Some(group(1)));
    assert_eq!(next_ack(&mut acks).await, Some(2));
    assert_eq!(next_ack(&mut acks).await, Some(3));
    assert_eq!(groups.recv().await, Some(group(2)));

    drop(feed);
    feeding.await.unwrap();
    assert_eq!(
        groups.recv().await,
        None,
        "the closed feed left the backend's queue open"
    );
}

#[tokio::test(start_paused = true)]
async fn the_last_group_of_an_object_leaves_no_ack_of_its_own() {
    let (feed, feeder, mut groups, mut acks) = one_group_feed();
    feed.group(group(9), None).unwrap();
    drop(feed);
    feeder.run().await;
    assert_eq!(groups.recv().await, Some(group(9)));
    assert_eq!(next_ack(&mut acks).await, None);
}

#[tokio::test(start_paused = true)]
async fn a_sender_running_past_its_acks_is_refused() {
    let (feed, _feeder, _groups, _acks) = one_group_feed();
    for tag in 0..MAX_GROUPS_AWAITING_BACKEND {
        feed.group(group(tag as u8), Some(ack(tag as u8))).unwrap();
    }
    let err = feed.group(group(0xff), None).unwrap_err();
    assert_eq!(err.code(), ErrorCode::FileTransferAheadOfStore);
}

#[tokio::test(start_paused = true)]
async fn a_group_the_backend_took_frees_its_place() {
    let (feed, feeder, mut groups, _acks) = one_group_feed();
    let feeding = tokio::spawn(feeder.run());
    for tag in 0..(3 * MAX_GROUPS_AWAITING_BACKEND) as u8 {
        feed.group(group(tag), Some(ack(tag))).unwrap();
        assert_eq!(groups.recv().await, Some(group(tag)));
    }
    drop(feed);
    feeding.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_backend_that_stopped_reading_ends_the_feeding() {
    let (feed, feeder, groups, mut acks) = one_group_feed();
    drop(groups);
    feed.group(group(1), Some(ack(1))).unwrap();
    feeder.run().await;
    assert_eq!(
        next_ack(&mut acks).await,
        None,
        "acked a group no backend took"
    );
    assert!(feed.ack(ack(2)).is_err(), "the feed outlived its feeder");
}

#[tokio::test(start_paused = true)]
async fn the_feeding_ends_with_the_store_though_the_feed_is_open() {
    let (feed, feeder, _groups, _acks) = one_group_feed();
    let stored = store_while_feeding(async { 7 }, feeder).await;
    assert_eq!(stored, 7);
    drop(feed);
}
