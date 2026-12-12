use super::*;
use crate::proto::outbound_sender::unbounded;
use bytes::BytesMut;
use citadel_types::crypto::SecurityLevel;
use std::time::Duration;

/// Long enough for a task that can go on to do so.
const A_WHILE: Duration = Duration::from_millis(50);

fn payload(n: u8) -> UdpQueueItem {
    (0, SecurityLevel::Standard, BytesMut::from(&[n][..]))
}

fn pending(backlog: &Arc<DatagramBacklog>) -> Pending {
    Pending {
        queue: VecDeque::new(),
        dropped: Arc::default(),
        backlog: backlog.clone(),
    }
}

#[citadel_io::tokio::test]
async fn a_sender_that_waits_for_room_is_paced_by_the_sink() {
    let backlog = Arc::new(DatagramBacklog::default());
    backlog.room().await.unwrap();
    backlog.added();
    backlog.room().await.expect("one waiting is few");
    backlog.added();
    assert!(
        citadel_io::time::timeout(A_WHILE, backlog.room())
            .await
            .is_err(),
        "the link has not taken the first yet"
    );
    let (room, ()) = citadel_io::tokio::join!(backlog.room(), async { backlog.done(1) });
    room.unwrap();
}

#[citadel_io::tokio::test]
async fn whoever_waits_is_told_when_nothing_will_be_sent_any_more() {
    let backlog = Arc::new(DatagramBacklog::default());
    let sends = SendsDatagrams(backlog.clone());
    backlog.added();
    backlog.added();
    let (room, ()) = citadel_io::tokio::join!(backlog.room(), async { drop(sends) });
    assert!(room.is_err());
}

#[citadel_io::tokio::test]
async fn a_stalled_sink_keeps_the_newest_payloads_and_no_more() {
    let (tx, rx) = unbounded();
    let backlog = Arc::new(DatagramBacklog::default());
    let mut pending = pending(&backlog);
    let mut incoming = Incoming(Some(rx));
    for n in 0..UDP_OUTBOUND_MAX_QUEUED + 10 {
        backlog.added();
        tx.unbounded_send(payload((n % 251) as u8)).unwrap();
    }
    drop(tx);

    incoming
        .while_(citadel_io::tokio::time::sleep(A_WHILE), &mut pending)
        .await;

    assert_eq!(pending.queue.len(), UDP_OUTBOUND_MAX_QUEUED);
    assert_eq!(pending.dropped.load(Ordering::Relaxed), 10);
    assert_eq!(pending.queue[0].2[0], 10, "the oldest went");
}
