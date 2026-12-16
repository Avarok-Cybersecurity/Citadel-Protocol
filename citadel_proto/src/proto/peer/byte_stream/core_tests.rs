use super::{end_of_stream, ChunkLimit, Unread};
use crate::proto::peer::byte_stream::MAX_STREAM_CHUNK_LEN;
use citadel_types::crypto::SecBuffer;
use std::io;

fn message(bytes: &[u8]) -> SecBuffer {
    SecBuffer::from(bytes)
}

/// Reads `unread` into buffers of `sizes`, in turn, until it is empty.
fn drain(unread: &mut Unread, sizes: &[usize]) -> Vec<u8> {
    let mut out = Vec::new();
    for size in sizes.iter().cycle() {
        if unread.bytes().is_empty() {
            break;
        }
        let mut buf = vec![0u8; *size];
        let n = unread.read_into(&mut buf);
        out.extend_from_slice(&buf[..n]);
    }
    out
}

#[test]
fn a_chunk_limit_of_zero_or_above_the_credit_window_is_refused() {
    assert!(ChunkLimit::new(0).is_err());
    assert!(ChunkLimit::new(MAX_STREAM_CHUNK_LEN + 1).is_err());
    assert!(ChunkLimit::new(1).is_ok());
    assert!(ChunkLimit::new(MAX_STREAM_CHUNK_LEN).is_ok());
}

#[test]
fn a_write_becomes_at_most_one_chunk() {
    let limit = ChunkLimit::new(5).unwrap();
    assert_eq!(limit.chunk(b"abcdefgh"), b"abcde");
    assert_eq!(limit.chunk(b"abc"), b"abc");
    assert_eq!(limit.chunk(b""), b"");
    assert_eq!(limit.len(), 5);
}

#[test]
fn a_partial_read_keeps_the_rest_for_the_next() {
    let mut unread = Unread::default();
    unread.hold(message(b"hello world"));
    let mut buf = [0u8; 4];
    assert_eq!(unread.read_into(&mut buf), 4);
    assert_eq!(&buf, b"hell");
    assert_eq!(unread.bytes(), b"o world");
    assert_eq!(unread.read_into(&mut buf), 4);
    assert_eq!(&buf, b"o wo");
    let mut big = [0u8; 64];
    assert_eq!(unread.read_into(&mut big), 3);
    assert_eq!(&big[..3], b"rld");
    assert!(unread.bytes().is_empty());
}

#[test]
fn reads_of_any_size_across_messages_lose_and_reorder_nothing() {
    let messages: Vec<Vec<u8>> = (0..20u8)
        .map(|i| (0..(i as usize * 37 + 1)).map(|j| (j as u8) ^ i).collect())
        .collect();
    let expected: Vec<u8> = messages.concat();
    for sizes in [&[1usize][..], &[3, 7, 64], &[1000], &[2, 1, 513]] {
        let mut unread = Unread::default();
        let mut got = Vec::new();
        for m in &messages {
            unread.hold(message(m));
            got.extend(drain(&mut unread, sizes));
        }
        assert_eq!(got, expected, "reads of {sizes:?}");
    }
}

#[test]
fn an_empty_message_holds_nothing_and_is_not_an_end() {
    let mut unread = Unread::default();
    unread.hold(message(b""));
    assert!(unread.bytes().is_empty());
    unread.hold(message(b"x"));
    assert_eq!(unread.bytes(), b"x");
}

#[test]
fn consuming_past_the_end_stops_at_the_end() {
    let mut unread = Unread::default();
    unread.hold(message(b"abc"));
    unread.consume(10);
    assert!(unread.bytes().is_empty());
}

#[test]
fn a_read_into_an_empty_buffer_takes_nothing() {
    let mut unread = Unread::default();
    unread.hold(message(b"abc"));
    assert_eq!(unread.read_into(&mut []), 0);
    assert_eq!(unread.bytes(), b"abc");
}

#[test]
fn an_end_with_no_reason_is_eof_and_one_with_a_reason_is_an_error() {
    assert!(end_of_stream(None::<&str>).is_ok());
    let err = end_of_stream(Some("renegotiation")).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
    assert!(err.to_string().contains("renegotiation"), "{err}");
}
