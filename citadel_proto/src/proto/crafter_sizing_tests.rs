//! Every sealed packet is built with room for its seal: after `protect_message_packet` the buffer
//! still has the capacity it was created with, which equals the sealed length exactly. A crafter
//! that leaves too little room makes the seal grow the buffer, and the grown capacity overshoots.
#![cfg(test)]

use crate::proto::packet_crafter::{do_connect, file, group, hole_punch, keep_alive, pre_connect};
use crate::proto::remote::Ticket;
use crate::proto::udp_packet_tests::connected_pair;
use bytes::BytesMut;
use citadel_types::crypto::SecurityLevel;
use citadel_types::prelude::ObjectId;
use std::path::PathBuf;

fn assert_exact(name: &str, level: SecurityLevel, packet: &BytesMut) {
    assert_eq!(
        packet.capacity(),
        packet.len(),
        "{name} at {level:?}: the seal grew the buffer, so the crafter did not presize it"
    );
}

#[test]
fn every_sampled_crafter_presizes_for_the_seal() {
    let (alice, _bob) = connected_pair(SecurityLevel::High);
    for level in [SecurityLevel::Standard, SecurityLevel::High] {
        let ticket = Ticket(9);
        let packets = [
            (
                "wave_ack",
                group::craft_wave_ack(&alice, ObjectId::zero(), 2, 3, 4, 5, Some(1..=7), level)
                    .unwrap()
                    .seal()
                    .unwrap(),
            ),
            (
                "success_ack",
                do_connect::craft_success_ack(&alice, 5, level, ticket)
                    .seal()
                    .unwrap(),
            ),
            (
                "keep_alive",
                keep_alive::craft_keep_alive_packet(&alice, 5, level)
                    .seal()
                    .unwrap(),
            ),
            (
                "begin_connect",
                pre_connect::craft_begin_connect(&alice, 5, level, ticket)
                    .unwrap()
                    .seal()
                    .unwrap(),
            ),
            (
                "revfs_delete",
                file::craft_revfs_delete(&alice, level, ticket, 5, 2, PathBuf::from("/a/b"))
                    .unwrap()
                    .seal()
                    .unwrap(),
            ),
            (
                "hole_punch",
                hole_punch::generate_packet(&alice, b"punch", level, 2),
            ),
        ];
        for (name, packet) in &packets {
            assert_exact(name, level, packet);
        }
    }
}
