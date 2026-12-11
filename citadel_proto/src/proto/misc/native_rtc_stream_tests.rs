use super::*;
use citadel_io::tokio::io::{AsyncReadExt, AsyncWriteExt};
use citadel_io::tokio::{self, sync::mpsc};

fn pair() -> (RtcByteStream, RtcByteStream) {
    let (a_tx, b_rx) = mpsc::channel(4);
    let (b_tx, a_rx) = mpsc::channel(4);
    let end = |sender, messages| RtcByteStream::new(RtcChannel { sender, messages });
    (end(a_tx, a_rx), end(b_tx, b_rx))
}

#[tokio::test]
async fn bytes_cross_whole_however_they_were_cut() {
    let (mut a, mut b) = pair();
    let sent: Vec<u8> = (0..RELIABLE_MESSAGE_LEN * 20 + 7)
        .map(|i| (i % 251) as u8)
        .collect();
    let expected = sent.clone();
    let writing = tokio::spawn(async move {
        a.write_all(&sent).await.unwrap();
        a.shutdown().await.unwrap();
        a
    });
    let mut read = Vec::new();
    b.read_to_end(&mut read).await.unwrap();
    assert!(read == expected);
    let _ = writing.await.unwrap();
}

#[tokio::test]
async fn no_message_is_longer_than_the_datagrams_can_wait_for() {
    let (tx, mut rx) = mpsc::channel(64);
    let (_peer, messages) = mpsc::channel(1);
    let mut stream = RtcByteStream::new(RtcChannel {
        sender: tx,
        messages,
    });
    stream.write_all(&[0; 100_000]).await.unwrap();
    drop(stream);
    while let Some(message) = rx.recv().await {
        assert!(message.len() <= RELIABLE_MESSAGE_LEN, "{}", message.len());
    }
}

#[tokio::test]
async fn a_write_to_a_closed_channel_fails() {
    let (mut a, b) = pair();
    drop(b);
    let err = a.write_all(&[1]).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    assert_eq!(a.read(&mut [0; 4]).await.unwrap(), 0);
}
