//! A path's first frame: a server reads it to tell a reattach from anything else, and a frame too
//! long to be a reattach is left to the session, which reads it under the stream's own bound.

use super::frame::{read_first_frame, write_frame, FirstFrame, Preface, MAX_FIRST_FRAME_LEN};
use crate::proto::misc::safe_split_stream;
use citadel_io::tokio;
use citadel_io::tokio::io::AsyncWriteExt;
use futures::StreamExt;

#[tokio::test]
async fn a_short_first_frame_is_read_whole_for_the_session() {
    let (mut near, mut far) = tokio::io::duplex(1024);
    write_frame(&mut near, b"key frame").await.unwrap();
    let first = read_first_frame(&mut far).await.unwrap();
    assert!(matches!(first, FirstFrame::Other(Preface::Frame(body)) if &body[..] == b"key frame"));
}

#[tokio::test]
async fn a_first_frame_too_long_for_a_reattach_is_not_refused_and_reaches_the_session_whole() {
    let len = MAX_FIRST_FRAME_LEN + 1;
    let prefix = u32::try_from(len).unwrap().to_be_bytes();
    let (mut near, mut far) = tokio::io::duplex(64);
    near.write_all(&prefix).await.unwrap();
    // Only the prefix has arrived: the server must not wait for the body, nor refuse the path.
    let first = read_first_frame(&mut far).await.unwrap();
    assert_eq!(
        match first {
            FirstFrame::Other(preface) => preface,
            FirstFrame::Reattach(_) => panic!("a long frame was taken for a reattach"),
        },
        Preface::Prefix(prefix)
    );

    // The session's reader, seeded with the prefix as `link::swap` seeds it, reads the frame
    // whole once its body arrives. Its writer spawns locally, as a single-threaded node's does.
    tokio::task::LocalSet::new()
        .run_until(read_the_rest(near, far, prefix, len))
        .await;
}

async fn read_the_rest(
    mut near: tokio::io::DuplexStream,
    far: tokio::io::DuplexStream,
    prefix: [u8; 4],
    len: usize,
) {
    let (_writer, mut reader) = safe_split_stream(far);
    reader.read_buffer_mut().extend_from_slice(&prefix);
    let body: Vec<u8> = (0..len).map(|i| i as u8).collect();
    let ((), frame) = futures::join!(
        async { near.write_all(&body).await.unwrap() },
        reader.next()
    );
    assert_eq!(&frame.unwrap().unwrap()[..], &body[..]);
}
