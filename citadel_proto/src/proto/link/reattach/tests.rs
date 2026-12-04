use super::frame::{
    decode_answer, encode_answer, encode_reattach, read_frame, sort_first_frame, write_frame,
    FirstFrame, Preface, MAX_FIRST_FRAME_LEN,
};
use super::*;
use crate::proto::link::test_policy::policy;
use crate::proto::link::{ManagedLinks, Millis, RuntimeClock};
use crate::proto::session_resume::ResumeToken;
use bytes::BytesMut;
use citadel_crypt::endpoint_crypto_container::EndpointRatchetConstructor;
use citadel_crypt::prelude::ConstructorOpts;
use citadel_crypt::ratchets::stacked::StackedRatchet;
use citadel_crypt::ratchets::Ratchet;
use citadel_io::tokio;
use citadel_types::crypto::SecurityLevel;
use std::sync::Arc;

type Constructor = <StackedRatchet as Ratchet>::Constructor;

const CID: u64 = 77;

/// One C2S session's keys: the client's end, which seals, and the server's, which opens.
fn session_keys() -> (StackedRatchet, StackedRatchet) {
    let opts = ConstructorOpts::new_vec_init(
        crate::proto::misc::session_security_settings::DEFAULT_SESSION_CRYPTO_PARAMS,
        SecurityLevel::Standard,
    );
    let psks: &[&[u8]] = &[b"session"];
    let mut client = Constructor::new_alice(opts.clone(), CID, 0).unwrap();
    let mut server = Constructor::new_bob(CID, opts, client.stage0_alice().unwrap(), psks).unwrap();
    client
        .stage1_alice(server.stage0_bob().unwrap(), psks)
        .unwrap();
    (client.finish().unwrap(), server.finish().unwrap())
}

fn holds() -> ReattachHolds {
    ReattachHolds::new(&ManagedLinks::new(Arc::new(RuntimeClock::new()), policy()).unwrap())
}

fn binding(attempt: u64) -> ReattachBinding {
    ReattachBinding {
        cid: CID,
        attempt,
        ratchet_version: 0,
        received: 9,
        resend_floor: 3,
        sent: 14,
        rekey_abandoned: false,
    }
}

fn frame(token: &ResumeToken, r: &StackedRatchet, attempt: u64) -> Reattach {
    let binding = binding(attempt);
    Reattach {
        binding,
        proof: seal_proof(r, &binding, token).unwrap(),
    }
}

/// A server whose session for `CID`, issued `token`, dropped at t = 1000 ms.
fn held(token: ResumeToken) -> ReattachHolds {
    let mut h = holds();
    h.dropped(CID, token, Millis(1_000));
    h
}

#[test]
fn a_proof_opens_only_under_its_own_ratchet_binding_and_token() {
    let (token, (client, server)) = (ResumeToken::generate(), session_keys());
    let (_, other) = session_keys();
    let proof = seal_proof(&client, &binding(1), &token).unwrap();
    assert!(proof_opens(&server, &binding(1), &token, &proof));
    assert!(!proof_opens(&other, &binding(1), &token, &proof), "keys");
    assert!(
        !proof_opens(&server, &binding(2), &token, &proof),
        "attempt"
    );
    let stranger = ResumeToken::generate();
    assert!(
        !proof_opens(&server, &binding(1), &stranger, &proof),
        "token"
    );
    let mut tampered = proof.clone();
    tampered[0] ^= 1;
    assert!(!proof_opens(&server, &binding(1), &token, &tampered));
}

#[test]
fn a_held_session_is_reattached_by_its_own_client() {
    let (token, (r, server)) = (ResumeToken::generate(), session_keys());
    let mut h = held(token);
    let f = frame(&token, &r, 1);
    let opens = |t: &ResumeToken| proof_opens(&server, &f.binding, t, &f.proof);
    assert_eq!(h.admit(&f, Some(token), Millis(2_000), opens), Ok(()));
}

#[test]
fn a_frame_admitted_once_is_never_admitted_again() {
    let (token, (r, _)) = (ResumeToken::generate(), session_keys());
    let mut h = held(token);
    let f = frame(&token, &r, 5);
    assert!(h.admit(&f, Some(token), Millis(2_000), |_| true).is_ok());
    h.dropped(CID, token, Millis(3_000));
    assert_eq!(
        h.admit(&f, Some(token), Millis(3_500), |_| true),
        Err(ReattachRefusal::StaleAttempt)
    );
    let next = frame(&token, &r, 6);
    assert!(h.admit(&next, Some(token), Millis(3_500), |_| true).is_ok());
}

#[test]
fn a_session_still_attached_is_taken_over_by_its_own_client() {
    let (token, (r, _)) = (ResumeToken::generate(), session_keys());
    let mut h = holds();
    let f = frame(&token, &r, 1);
    assert_eq!(h.admit(&f, Some(token), Millis(2_000), |_| true), Ok(()));
}

#[test]
fn no_session_is_not_held_and_is_never_proof_checked() {
    let (token, (r, _)) = (ResumeToken::generate(), session_keys());
    let mut h = held(token);
    let mut asked = false;
    let f = frame(&token, &r, 1);
    let refused = h.admit(&f, None, Millis(2_000), |_| {
        asked = true;
        true
    });
    assert_eq!(refused, Err(ReattachRefusal::NotHeld));
    assert!(!asked);
}

#[test]
fn a_new_session_for_the_cid_starts_its_attempts_over() {
    let (token, (r, _)) = (ResumeToken::generate(), session_keys());
    let mut h = held(token);
    assert!(h
        .admit(&frame(&token, &r, 9), Some(token), Millis(2_000), |_| true)
        .is_ok());
    let reborn = ResumeToken::generate();
    let f = frame(&reborn, &r, 1);
    assert_eq!(h.admit(&f, Some(reborn), Millis(2_000), |_| true), Ok(()));
}

#[test]
fn a_hold_ends_at_the_grace() {
    let (token, (r, _)) = (ResumeToken::generate(), session_keys());
    let end = Millis(1_000).after(policy().reattach_grace);
    let mut h = held(token);
    let f = frame(&token, &r, 1);
    assert!(h
        .admit(&f, Some(token), Millis(end.0 - 1), |_| true)
        .is_ok());
    let mut h = held(token);
    assert_eq!(
        h.admit(&f, Some(token), end, |_| true),
        Err(ReattachRefusal::GraceExpired)
    );
}

#[test]
fn a_proof_that_does_not_open_is_refused_and_burns_no_attempt() {
    let (token, (r, server)) = (ResumeToken::generate(), session_keys());
    let mut h = held(token);
    let forged = frame(&token, &session_keys().0, 1);
    let opens = |t: &ResumeToken| proof_opens(&server, &forged.binding, t, &forged.proof);
    assert_eq!(
        h.admit(&forged, Some(token), Millis(2_000), opens),
        Err(ReattachRefusal::ProofInvalid)
    );
    let real = frame(&token, &r, 1);
    let opens = |t: &ResumeToken| proof_opens(&server, &real.binding, t, &real.proof);
    assert!(h.admit(&real, Some(token), Millis(2_000), opens).is_ok());
}

#[test]
fn the_frames_cross_the_wire_intact_and_are_told_from_a_key_frame() {
    let (token, (r, server)) = (ResumeToken::generate(), session_keys());
    let sent = frame(&token, &r, 1);
    let body = BytesMut::from(&encode_reattach(&sent).unwrap()[..]);
    let FirstFrame::Reattach(got) = sort_first_frame(body).unwrap() else {
        panic!("a reattach frame was not recognised");
    };
    assert_eq!(got.binding, sent.binding);
    assert!(proof_opens(&server, &got.binding, &token, &got.proof));

    let key_frame = BytesMut::from(&u128::MAX.to_be_bytes()[..]);
    assert!(matches!(
        sort_first_frame(key_frame.clone()).unwrap(),
        FirstFrame::Other(Preface::Frame(other)) if other == key_frame
    ));
    let mut garbled = BytesMut::from(&frame::MAGIC[..]);
    garbled.extend_from_slice(&[0xFF; 3]);
    assert!(sort_first_frame(garbled).is_err());

    let answers = [
        ReattachAnswer::Reattached(Reattached {
            latest_version: 4,
            received: 12,
        }),
        ReattachAnswer::Refused(ReattachRefused {
            reason: ReattachRefusal::GraceExpired,
        }),
    ];
    for answer in answers {
        assert_eq!(
            decode_answer(&encode_answer(&answer).unwrap()).unwrap(),
            answer
        );
    }
    assert!(decode_answer(&key_frame).is_err());
}

#[tokio::test]
async fn a_first_frame_is_read_without_taking_what_follows() {
    let (mut near, mut far) = tokio::io::duplex(1024);
    write_frame(&mut near, b"first").await.unwrap();
    write_frame(&mut near, b"second").await.unwrap();
    let first = read_frame(&mut far, MAX_FIRST_FRAME_LEN).await.unwrap();
    assert_eq!(&first[..], b"first");
    let second = read_frame(&mut far, MAX_FIRST_FRAME_LEN).await.unwrap();
    assert_eq!(&second[..], b"second");

    let (mut near, mut far) = tokio::io::duplex(64);
    let huge = u32::try_from(MAX_FIRST_FRAME_LEN + 1).unwrap();
    use citadel_io::tokio::io::AsyncWriteExt;
    near.write_all(&huge.to_be_bytes()).await.unwrap();
    let err = read_frame(&mut far, MAX_FIRST_FRAME_LEN).await.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
}
