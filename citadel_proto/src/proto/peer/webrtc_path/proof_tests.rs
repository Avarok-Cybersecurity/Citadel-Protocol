use super::super::transports::{choose, DirectTransports, PathTransport};
use super::*;

const ALICE: [u8; 32] = [0xa1; 32];
const BOB: [u8; 32] = [0xb0; 32];
const SERVER: [u8; 32] = [0x5e; 32];

fn sees(local: [u8; 32], remote: [u8; 32], peer: PeerProof) -> RouteProof {
    RouteProof {
        peer,
        certificates: Fingerprints { local, remote },
    }
}

#[test]
fn each_end_accepts_the_other_when_they_see_the_same_certificates() {
    let alice = sees(ALICE, BOB, PeerProof::Certificates);
    let bob = sees(BOB, ALICE, PeerProof::Certificates);
    assert_eq!(bob.probe(&alice.payload(7)), Ok(7));
    assert_eq!(alice.answer(&bob.payload(7)), Ok(7));
}

#[test]
fn a_certificate_swapped_on_the_way_is_refused_by_both_ends() {
    for (alice, bob) in [
        ((ALICE, SERVER), (BOB, SERVER)),
        ((ALICE, SERVER), (BOB, ALICE)),
        ((ALICE, BOB), (BOB, SERVER)),
    ] {
        let alice = sees(alice.0, alice.1, PeerProof::Certificates);
        let bob = sees(bob.0, bob.1, PeerProof::Certificates);
        assert_eq!(
            bob.probe(&alice.payload(7)),
            Err(Refused::CertificatesDiffer)
        );
        assert_eq!(
            alice.probe(&bob.payload(7)),
            Err(Refused::CertificatesDiffer)
        );
        assert_eq!(
            alice.answer(&bob.payload(7)),
            Err(Refused::CertificatesDiffer)
        );
    }
}

#[test]
fn a_probe_echoed_back_to_its_sender_proves_nothing() {
    let alice = sees(ALICE, BOB, PeerProof::Certificates);
    assert_eq!(
        alice.answer(&alice.payload(7)),
        Err(Refused::CertificatesDiffer)
    );
}

#[test]
fn a_peer_that_can_name_certificates_must() {
    let alice = sees(ALICE, BOB, PeerProof::Certificates);
    let bare = 7u64.to_be_bytes();
    assert_eq!(alice.probe(&bare), Err(Refused::CertificatesMissing));
    assert_eq!(alice.answer(&bare), Err(Refused::CertificatesMissing));
}

#[test]
fn only_a_whole_payload_is_read() {
    let alice = sees(ALICE, BOB, PeerProof::Certificates);
    let whole = sees(BOB, ALICE, PeerProof::Certificates).payload(7);
    for cut in [0, 7, 9, 40, 71] {
        assert_eq!(alice.probe(&whole[..cut]), Err(Refused::Malformed), "{cut}");
    }
    let mut longer = whole;
    longer.push(0);
    assert_eq!(alice.probe(&longer), Err(Refused::Malformed));
}

#[test]
fn an_old_browser_is_met_with_the_nonce_alone() {
    let alice = sees(ALICE, BOB, PeerProof::PredatesCertificates);
    let sent = alice.payload(alice.first_nonce(u64::MAX));
    assert_eq!(sent.len(), 8, "all an old browser reads");
    let old_browsers_probe = 0x0123_4567_89ab_cdefu64;
    assert_eq!(
        alice.probe(&old_browsers_probe.to_be_bytes()),
        Ok(old_browsers_probe)
    );
    // It answers with the nonce it was sent, mark and all.
    assert!(alice.answer(&sent).is_ok());
}

#[test]
fn versions_lowered_on_the_way_do_not_avoid_the_check() {
    // Two browsers of this version, each told by the server that the other is an old one.
    let PathTransport::WebRtc { proof, .. } = choose(DirectTransports::WEBRTC, None) else {
        panic!("an old browser is still met on WebRTC");
    };
    let alice = sees(ALICE, SERVER, proof);
    let bob = sees(BOB, SERVER, proof);
    for random in [0, 1, u64::MAX] {
        let first = bob.first_nonce(random);
        // A route's nonces count up from its first.
        for nonce in [first, first + 1_000_000] {
            assert_eq!(
                alice.probe(&bob.payload(nonce)),
                Err(Refused::VersionChanged)
            );
            assert_eq!(
                bob.probe(&alice.payload(alice.first_nonce(random))),
                Err(Refused::VersionChanged)
            );
        }
    }
    let bob_was_told = sees(BOB, SERVER, PeerProof::Certificates);
    assert_eq!(
        alice.probe(&bob_was_told.payload(7)),
        Err(Refused::CertificatesDiffer)
    );
    assert_eq!(
        bob_was_told.probe(&alice.payload(alice.first_nonce(7))),
        Err(Refused::CertificatesMissing)
    );
}
