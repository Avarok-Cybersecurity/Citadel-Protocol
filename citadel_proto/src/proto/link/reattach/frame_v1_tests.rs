//! A 0.12.9 client's reattach, which carries no count, against a server that journals.

use super::frame::{self, sort_first_frame, FirstFrame};
use bytes::BytesMut;
use citadel_user::serialization::SyncIO;

#[test]
fn a_reattach_from_a_client_without_a_journal_is_told_apart_and_refused_as_not_held() {
    let mut outdated = BytesMut::from(&frame::MAGIC_V1[..]);
    outdated.extend_from_slice(&[1, 2, 3]);
    assert!(matches!(
        sort_first_frame(outdated).unwrap(),
        FirstFrame::Outdated
    ));
    let answer = frame::encode_outdated_answer().unwrap();
    let body = answer.strip_prefix(frame::MAGIC_V1.as_slice()).unwrap();
    let read = v1::Answer::deserialize_from_owned_vector(body.to_vec()).unwrap();
    assert_eq!(
        read,
        v1::Answer::Refused(v1::Refused {
            reason: v1::Refusal::NotHeld
        })
    );
}

/// 0.12.9's answer types, frozen: what a client of that version decodes.
mod v1 {
    use serde::{Deserialize, Serialize};

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub(super) enum Refusal {
        NotHeld,
        GraceExpired,
        StaleAttempt,
        ProofInvalid,
    }

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub(super) struct Refused {
        pub(super) reason: Refusal,
    }

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub(super) struct Reattached {
        pub(super) latest_version: u32,
    }

    #[expect(variant_size_differences, reason = "a frozen copy of 0.12.9's shape")]
    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub(super) enum Answer {
        Reattached(Reattached),
        Refused(Refused),
    }
}
