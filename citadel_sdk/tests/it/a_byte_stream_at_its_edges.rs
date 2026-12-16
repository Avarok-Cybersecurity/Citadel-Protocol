//! A byte stream (`PeerByteStream`) at the edges of its reads and writes, over a client-server
//! channel.
//!
//! - A zero-length read returns at once, even with nothing received, and takes nothing.
//! - An empty write sends no message; a write longer than the chunk length sends one message of
//!   exactly the chunk length, as the server sees it on the channel.
//! - After a shutdown, writes are refused with `BrokenPipe`, while reads go on.
#![cfg(not(target_family = "wasm"))]

#[cfg(all(test, feature = "localhost-testing"))]
mod tests {
    use crate::a_byte_stream_over_c2s::tests::run_c2s;
    use crate::byte_stream::{assert_same, payload, CHUNK};
    use citadel_io::tokio;
    use citadel_io::tokio::io::{AsyncReadExt, AsyncWriteExt};
    use citadel_sdk::prelude::*;
    use futures::{FutureExt, StreamExt};

    /// Echoes the client's bytes back until the client's stream ends.
    async fn echo(channel: PeerChannel<StackedRatchet>) -> Result<(), NetworkError> {
        let (mut rd, mut wr) = PeerByteStream::new(channel, CHUNK)?.into_split();
        let _ = tokio::io::copy(&mut rd, &mut wr).await?;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_zero_length_read_returns_at_once_and_takes_nothing() {
        let client = |mut stream: PeerByteStream<StackedRatchet>| async move {
            // The server writes only in reply, so nothing has been received yet.
            let read = stream.read(&mut []).now_or_never();
            assert!(
                matches!(read, Some(Ok(0))),
                "a zero-length read waited for a message: {read:?}"
            );
            stream.write_all(b"ping").await?;
            stream.flush().await?;
            let mut back = [0u8; 4];
            stream.read_exact(&mut back).await?;
            assert_eq!(&back, b"ping");
            Ok(())
        };
        run_c2s(echo, client, None).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_empty_write_sends_no_message_and_a_long_one_sends_one_chunk() {
        // Replies with the length of the first message the client sent, then that message.
        let server = |channel: PeerChannel<StackedRatchet>| async move {
            let (mut tx, mut rx) = channel.split();
            let first = rx
                .next()
                .await
                .ok_or_else(|| NetworkError::msg("the channel ended"))?;
            let len = first.as_ref().len() as u64;
            tx.send(len.to_be_bytes().to_vec()).await?;
            tx.send(first).await?;
            // Holds the connection open until the client is done with it.
            std::future::pending::<()>().await;
            Ok(())
        };
        let client = |mut stream: PeerByteStream<StackedRatchet>| async move {
            assert_eq!(stream.max_chunk_len(), CHUNK);
            assert_eq!(stream.write(&[]).await?, 0, "an empty write wrote bytes");
            let data = payload(CHUNK + 5);
            assert_eq!(
                stream.write(&data).await?,
                CHUNK,
                "a long write wrote other than one chunk"
            );
            stream.flush().await?;
            let mut len = [0u8; 8];
            stream.read_exact(&mut len).await?;
            assert_eq!(
                u64::from_be_bytes(len),
                CHUNK as u64,
                "the first message the server got was not the long write's one chunk"
            );
            let mut first = vec![0u8; CHUNK];
            stream.read_exact(&mut first).await?;
            assert_same(&first, &data[..CHUNK]);
            Ok(())
        };
        run_c2s(server, client, None).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn after_a_shutdown_writes_are_refused_and_reads_go_on() {
        let client = |mut stream: PeerByteStream<StackedRatchet>| async move {
            stream.write_all(b"abc").await?;
            stream.shutdown().await?;
            let err = stream
                .write(b"d")
                .await
                .expect_err("a write after the shutdown was taken");
            assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe, "{err}");
            let mut back = [0u8; 3];
            stream.read_exact(&mut back).await?;
            assert_eq!(&back, b"abc", "the bytes written before the shutdown");
            Ok(())
        };
        run_c2s(echo, client, None).await;
    }
}
