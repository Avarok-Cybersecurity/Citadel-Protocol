use super::*;

fn policy(max_frames: usize, max_bytes: usize) -> JournalPolicy {
    JournalPolicy {
        max_frames,
        max_bytes,
        ack_every: 1,
    }
}

fn frame(id: u8) -> OutboundPacket {
    OutboundPacket::Contiguous(BytesMut::from(&[id, id][..]))
}

fn ids(packets: Vec<OutboundPacket>) -> Vec<u8> {
    packets
        .into_iter()
        .map(|packet| match packet {
            OutboundPacket::Contiguous(buf) => buf[0],
            other => panic!("unexpected {other:?}"),
        })
        .collect()
}

fn journal_of(n: u8, policy: JournalPolicy) -> LinkJournal {
    let mut journal = LinkJournal::new(policy);
    for id in 1..=n {
        journal.record(&frame(id));
    }
    journal
}

#[test]
fn the_frames_after_the_other_ends_count_are_sent_again_in_order() {
    let journal = journal_of(5, policy(16, 1024));
    assert_eq!(ids(journal.tail_after(2).unwrap()), vec![3, 4, 5]);
    assert_eq!(ids(journal.tail_after(5).unwrap()), Vec::<u8>::new());
    assert_eq!(ids(journal.tail_after(0).unwrap()), vec![1, 2, 3, 4, 5]);
}

#[test]
fn an_acknowledgement_trims_what_the_other_end_counted() {
    let mut journal = journal_of(5, policy(16, 1024));
    journal.ack(3);
    assert_eq!(journal.kept(), (2, 4));
    assert_eq!(ids(journal.tail_after(3).unwrap()), vec![4, 5]);
    assert_eq!(journal.tail_after(2).err(), Some(TailError::Overflowed));
    journal.ack(99);
    assert_eq!(
        journal.kept(),
        (0, 0),
        "an ack past what was sent trims to the end, no further"
    );
    assert_eq!(journal.sent(), 5);
}

#[test]
fn past_its_frame_bound_the_journal_cannot_resend_from_before_what_it_kept() {
    let journal = journal_of(10, policy(4, 1024));
    assert_eq!(journal.kept(), (4, 8));
    assert_eq!(ids(journal.tail_after(6).unwrap()), vec![7, 8, 9, 10]);
    assert_eq!(journal.tail_after(5).err(), Some(TailError::Overflowed));
}

#[test]
fn past_its_byte_bound_the_journal_lets_its_oldest_frames_go() {
    let journal = journal_of(10, policy(64, 7));
    assert_eq!(journal.kept(), (3, 6));
    assert_eq!(journal.tail_after(6).err(), Some(TailError::Overflowed));
    assert_eq!(ids(journal.tail_after(7).unwrap()), vec![8, 9, 10]);
}

#[test]
fn a_count_above_what_was_sent_is_refused() {
    let journal = journal_of(3, policy(16, 1024));
    assert_eq!(journal.tail_after(4).err(), Some(TailError::Ahead));
}

#[test]
fn a_flush_barrier_is_not_a_frame() {
    let mut journal = LinkJournal::new(policy(16, 1024));
    let (tx, _rx) = citadel_io::tokio::sync::oneshot::channel();
    journal.record(&OutboundPacket::Flush(tx));
    assert_eq!(journal.sent(), 0);
}

#[test]
fn a_fenced_reader_counts_nothing_more() {
    let mut inbound = Inbound::default();
    let first = inbound.generation();
    assert!(inbound.count(first, 2).is_some());
    assert_eq!(inbound.fence(), 1);
    assert_eq!(inbound.count(first, 2), None);
    assert_eq!(inbound.received(), 1);
    let second = inbound.generation();
    assert_eq!(inbound.count(second, 2).unwrap().ack, Some(2));
}

#[test]
fn the_count_is_acknowledged_every_ack_every_frames() {
    let mut inbound = Inbound::default();
    let generation = inbound.generation();
    let acks: Vec<_> = (0..7)
        .map(|_| inbound.count(generation, 3).unwrap().ack)
        .collect();
    assert_eq!(acks, vec![None, None, Some(3), None, None, Some(6), None]);
}

#[test]
fn a_ledger_whose_peer_does_not_journal_keeps_and_acknowledges_nothing() {
    let ledger = LinkLedger::new(policy(16, 1024));
    ledger.record(&frame(1));
    ledger.off();
    ledger.record(&frame(2));
    assert_eq!(
        ledger.can_resend_after(1).err(),
        Some(TailError::Ahead),
        "nothing was kept, so nothing counts as sent"
    );
    assert_eq!(ledger.count(ledger.generation()).unwrap().ack, None);
}

#[test]
fn a_rekey_round_abandoned_while_the_stream_ran_unsettles_the_session() {
    let ledger = LinkLedger::new(policy(16, 1024));
    ledger.stream_started(2);
    assert!(ledger.rekey_settled(2));
    assert!(!ledger.rekey_settled(3));
}
