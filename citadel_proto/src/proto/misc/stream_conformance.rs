//! What every C2S byte stream must do, whatever carries it. The same checks run over TCP, the
//! WebSocket and WebTransport (`stream_conformance_tests`): the session above reads and writes
//! bytes and must not be able to tell which transport it was given.
//!
//! Each check takes a freshly connected `(client, server)` pair from the transport's [`Connect`].

use citadel_io::tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use std::future::Future;
use std::time::Duration;

/// Test bound: a check that would hang fails after this instead of stalling the suite.
const PATIENCE: Duration = Duration::from_secs(20);

/// Large enough to cross every transport's buffering: QUIC flow-control windows, WebSocket frame
/// sizes and TCP socket buffers.
const LARGE: usize = 1 << 20;

pub(crate) trait Duplex: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Duplex for T {}

async fn within<T>(what: &str, work: impl Future<Output = T>) -> T {
    citadel_io::time::timeout(PATIENCE, work)
        .await
        .unwrap_or_else(|_| panic!("{what} did not finish within {PATIENCE:?}"))
}

async fn send(to: &mut impl Duplex, bytes: &[u8]) {
    to.write_all(bytes).await.expect("write");
    to.flush().await.expect("flush");
}

async fn take(from: &mut impl Duplex, len: usize) -> Vec<u8> {
    let mut got = vec![0u8; len];
    from.read_exact(&mut got).await.expect("read");
    got
}

/// Bytes written on one end arrive at the other, in both directions; the server may speak first.
pub(crate) async fn round_trips(client: &mut impl Duplex, server: &mut impl Duplex) {
    within("a round trip", async {
        send(client, b"hello").await;
        assert_eq!(take(server, 5).await, b"hello");
        send(server, b"and back").await;
        assert_eq!(take(client, 8).await, b"and back");
        send(server, b"server first").await;
        assert_eq!(take(client, 12).await, b"server first");
    })
    .await;
}

/// Many small writes arrive in the order written.
pub(crate) async fn keeps_order(a: &mut impl Duplex, b: &mut impl Duplex) {
    within("ordered small writes", async {
        for n in 0u32..512 {
            a.write_all(&n.to_be_bytes()).await.expect("write");
        }
        a.flush().await.expect("flush");
        for n in 0u32..512 {
            assert_eq!(take(b, 4).await, n.to_be_bytes(), "write {n} out of order");
        }
    })
    .await;
}

/// A megabyte written while the other end reads arrives intact.
pub(crate) async fn carries_large(a: &mut impl Duplex, b: &mut impl Duplex) {
    let sent: Vec<u8> = (0..LARGE).map(|i| (i % 251) as u8).collect();
    let got = within("a large transfer", async {
        let (_, got) = citadel_io::tokio::join!(send(a, &sent), take(b, LARGE));
        got
    })
    .await;
    assert!(got == sent, "the large transfer changed in transit");
}

/// Shutting down one end's writes is end-of-stream at the other, after everything written.
pub(crate) async fn shutdown_is_eof(a: &mut impl Duplex, b: &mut impl Duplex) {
    within("end of stream", async {
        send(a, b"last").await;
        a.shutdown().await.expect("shutdown");
        assert_eq!(take(b, 4).await, b"last");
        let mut rest = Vec::new();
        b.read_to_end(&mut rest).await.expect("read to the end");
        assert!(rest.is_empty(), "bytes after the last write: {rest:?}");
    })
    .await;
}

/// An end that goes away ends the other end's reads, with end-of-stream or an error: never a hang.
pub(crate) async fn a_dropped_end_ends_reads(dropped: impl Duplex, b: &mut impl Duplex) {
    drop(dropped);
    within("a read after the other end went away", async {
        let mut byte = [0u8; 1];
        match b.read(&mut byte).await {
            Ok(0) | Err(_) => {}
            Ok(n) => panic!("{n} bytes from an end that was dropped"),
        }
    })
    .await;
}

/// How a transport's suite gets each fresh `(client, server)` pair.
pub(crate) trait Connect {
    type Client: Duplex;
    type Server: Duplex;
    async fn connect(&mut self) -> (Self::Client, Self::Server);
}

/// Every check, each pair fresh from `transport`.
pub(crate) async fn full_suite(transport: &mut impl Connect) {
    let (mut client, mut server) = within("connecting", transport.connect()).await;
    round_trips(&mut client, &mut server).await;
    keeps_order(&mut client, &mut server).await;
    keeps_order(&mut server, &mut client).await;
    carries_large(&mut client, &mut server).await;
    carries_large(&mut server, &mut client).await;
    shutdown_is_eof(&mut client, &mut server).await;

    let (mut client, mut server) = within("connecting", transport.connect()).await;
    round_trips(&mut client, &mut server).await;
    shutdown_is_eof(&mut server, &mut client).await;

    let (client, mut server) = within("connecting", transport.connect()).await;
    a_dropped_end_ends_reads(client, &mut server).await;

    let (mut client, server) = within("connecting", transport.connect()).await;
    a_dropped_end_ends_reads(server, &mut client).await;
}
