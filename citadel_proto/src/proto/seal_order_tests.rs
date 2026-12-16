//! A packet's anti-replay number is drawn when it is sealed, and the receiver refuses a number
//! more than `HISTORY_LEN` below the highest it has accepted. Several tasks seal under one key, so
//! a sender held between the draw and the enqueue (preempted under load) is overtaken by every
//! packet the others send meanwhile. In the captured 18-minute stalls a genuine message was
//! overtaken by 1,036 to 6,339 packets, refused by a window of 1,024, and the receiver's ordered
//! channel waited for it forever. The window must hold that, with a wide margin.
#![cfg(test)]

use crate::constants::HDP_HEADER_BYTE_LEN;
use crate::proto::outbound_sender::{unbounded, OutboundPacket, OutboundPrimaryStreamSender};
use crate::proto::packet_crafter::ObjectTransmitter;
use crate::proto::remote::Ticket;
use crate::proto::seal_order_hook;
use crate::proto::state_container::VirtualTargetType;
use crate::proto::udp_packet_tests::connected_pair;
use crate::proto::validation::aead::validate_custom;
use citadel_crypt::ratchets::ratchet_manager::RatchetMessage;
use citadel_crypt::ratchets::stacked::StackedRatchet;
use citadel_crypt::ratchets::Ratchet;
use citadel_types::crypto::SecurityLevel;
use citadel_types::proto::ObjectId;
use netbeam::time_tracker::TimeTracker;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;

const LEVEL: SecurityLevel = SecurityLevel::Standard;
/// How long the overtaking sender may make no progress before it counts as held back.
const NO_PROGRESS: Duration = Duration::from_secs(1);
/// The most packets that overtook a genuine one in the captured stalls.
const WORST_OVERTAKE_SEEN: u64 = 6_339;

fn send_message(stream: &OutboundPrimaryStreamSender, sender: &StackedRatchet, group: u64) {
    let target = VirtualTargetType::LocalGroupServer {
        session_cid: sender.get_cid(),
    };
    ObjectTransmitter::transmit_message(
        stream.clone(),
        ObjectId(group as u128),
        sender.clone(),
        RatchetMessage::Truncate(group as u32),
        LEVEL,
        group,
        Ticket(group as u128),
        TimeTracker::new(),
        target,
        None,
    )
    .unwrap();
}

#[test]
fn a_sender_held_between_draw_and_enqueue_survives_ten_times_the_worst_overtake_seen() {
    let (sender, receiver) = connected_pair(LEVEL);
    let (tx, mut rx) = unbounded();
    let stream = OutboundPrimaryStreamSender::from(tx);

    // A: draws its number, then is held before it queues the packet.
    let (sealed_tx, sealed_rx) = mpsc::channel::<()>();
    let (go_tx, go_rx) = mpsc::channel::<()>();
    let held = {
        let (stream, sender) = (stream.clone(), sender.clone());
        std::thread::spawn(move || {
            seal_order_hook::arm(move || {
                let _ = sealed_tx.send(());
                let _ = go_rx.recv();
            });
            send_message(&stream, &sender, 0);
            seal_order_hook::disarm();
        })
    };
    sealed_rx.recv().unwrap();

    // B: sends ten times the worst overtake seen meanwhile, unless it is made to wait behind A.
    let sent = Arc::new(AtomicU64::new(0));
    let total = 10 * WORST_OVERTAKE_SEEN;
    let overtaking = {
        let (stream, sender, sent) = (stream.clone(), sender.clone(), sent.clone());
        std::thread::spawn(move || {
            for group in 1..=total {
                send_message(&stream, &sender, group);
                let _ = sent.fetch_add(1, Ordering::SeqCst);
            }
        })
    };
    // Let B run until it has sent everything or stops making progress (held behind A).
    let mut last = u64::MAX;
    loop {
        let now = sent.load(Ordering::SeqCst);
        if now == total || now == last {
            break;
        }
        last = now;
        std::thread::sleep(NO_PROGRESS);
    }
    go_tx.send(()).unwrap();
    held.join().unwrap();
    overtaking.join().unwrap();

    let refused: Vec<u64> = std::iter::from_fn(|| rx.try_recv().ok())
        .filter_map(|packet| {
            let OutboundPacket::Contiguous(mut packet) = packet else {
                panic!("a group header is one contiguous packet");
            };
            let header = packet.split_to(HDP_HEADER_BYTE_LEN);
            let group = zerocopy::Ref::<_, crate::proto::packet::HdpHeader>::new(&header[..])
                .unwrap()
                .group
                .get();
            validate_custom(&receiver, &header, packet)
                .is_none()
                .then_some(group)
        })
        .collect();
    assert!(
        refused.is_empty(),
        "the receiver refused groups {refused:?}: sealed before {total} others, queued after them"
    );
}
