//! A probe is accepted only from the peer session, intact, and only once.

use super::*;
use crate::constants::HDP_HEADER_BYTE_LEN;
use crate::proto::udp_packet_tests::connected_pair;
use crate::proto::validation::aead::validate_custom;

const LEVEL: SecurityLevel = SecurityLevel::Standard;

/// The aux command and nonce `receiver` reads from `packet`, if it accepts it.
fn accept(receiver: &impl Ratchet, mut packet: BytesMut) -> Option<(u8, u64)> {
    let header = packet.split_to(HDP_HEADER_BYTE_LEN);
    let (header, body) = validate_custom(receiver, &header, packet)?;
    Some((header.cmd_aux, nonce_of(&body)?))
}

#[test]
fn the_peer_reads_a_probe_and_its_answer_with_the_nonce_intact() {
    let (alice, bob) = connected_pair(LEVEL);
    let probe = seal(&alice, false, 0xfeed_beef, LEVEL, 9).unwrap();
    assert_eq!(accept(&bob, probe), Some((path_probe::PROBE, 0xfeed_beef)));
    let answer = seal(&bob, true, 0xfeed_beef, LEVEL, 5).unwrap();
    assert_eq!(
        accept(&alice, answer),
        Some((path_probe::PROBE_ACK, 0xfeed_beef))
    );
}

#[test]
fn a_tampered_or_replayed_probe_is_refused() {
    let (alice, bob) = connected_pair(LEVEL);
    let probe = seal(&alice, true, 42, LEVEL, 9).unwrap();
    let mut forged = probe.clone();
    let last = forged.len() - 1;
    forged[last] ^= 1;
    assert_eq!(accept(&bob, forged), None, "a flipped bit fails the seal");

    let mut rewritten = probe.clone();
    rewritten[HDP_HEADER_BYTE_LEN] ^= 1;
    assert_eq!(accept(&bob, rewritten), None, "the nonce cannot be changed");

    assert!(accept(&bob, probe.clone()).is_some());
    assert_eq!(accept(&bob, probe), None, "a copy is refused as a replay");
}

#[test]
fn a_probe_sealed_by_another_session_is_refused() {
    let (alice, _bob) = connected_pair(LEVEL);
    let (_carol, dave) = connected_pair(LEVEL);
    let probe = seal(&alice, true, 7, LEVEL, 9).unwrap();
    assert_eq!(accept(&dave, probe), None);
}

#[test]
fn only_an_eight_byte_payload_is_a_nonce() {
    assert_eq!(nonce_of(&7u64.to_be_bytes()), Some(7));
    assert_eq!(nonce_of(&[0; 7]), None);
    assert_eq!(nonce_of(&[0; 9]), None);
    assert!(is_probe(path_probe::PROBE) && is_probe(path_probe::PROBE_ACK));
    assert!(!is_probe(
        crate::proto::packet::packet_flags::cmd::aux::udp::HOLE_PUNCH
    ));
}
