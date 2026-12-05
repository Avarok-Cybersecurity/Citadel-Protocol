//! How a repath's subscription is read: the answer, the events that are not it, and the
//! subscription that ends without one. Real `NodeResult`s on a stream; no node, no mock.

use super::*;
use citadel_io::tokio;
use citadel_io::ErrorCode;
use citadel_proto::prelude::{Disconnect, RepathResult, StackedRatchet, Ticket};

fn repath(healing: bool) -> NodeResult<StackedRatchet> {
    NodeResult::Repath(RepathResult {
        ticket: Ticket(1),
        session_cid: 1,
        healing,
    })
}

fn not_an_answer() -> NodeResult<StackedRatchet> {
    NodeResult::Disconnect(Disconnect {
        ticket: Ticket(1),
        cid_opt: Some(1),
        success: true,
        conn_type: None,
        message: String::new(),
        disconnect_token: None,
        reason: None,
    })
}

#[tokio::test]
async fn a_repath_is_answered_by_whether_it_heals() {
    for healing in [true, false] {
        let mut results = futures::stream::iter([repath(healing)]);
        assert_eq!(repath_answered(&mut results).await.unwrap(), healing);
    }
}

#[tokio::test]
async fn events_before_the_answer_are_skipped() {
    let mut results = futures::stream::iter([not_an_answer(), repath(true)]);
    assert!(repath_answered(&mut results).await.unwrap());
}

#[tokio::test]
async fn a_subscription_that_ends_unanswered_is_the_kernel_gone() {
    let mut results = futures::stream::iter([not_an_answer()]);
    let err = repath_answered(&mut results).await.unwrap_err();
    assert_eq!(err.code(), ErrorCode::RemoteKernelStreamDied);
}
