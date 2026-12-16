//! Every transport delivers a burst held in several buffers whole, however it is asked to take
//! it: each write half under every [`Gather`], and each unsplit stream written vectored. A
//! transport that takes one buffer per write is still handed several, and the loops in
//! `frame_sink` must write the rest of the burst after each short write.

use super::citadel_stream::CitadelStream;
use super::citadel_stream_tests::{quic_pair, tcp_pair, tls_pair};
use super::frame_sink::{write_all_parts, write_all_vectored, FrameSink, Gather};
use super::net::GenericNetworkStream;
use super::stream_conformance::Connect;
use super::stream_conformance_tests::{run, websocket_listener, webtransport_listener};
use bytes::Bytes;
use citadel_io::tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

/// Test bound: a burst that never arrives fails the test instead of hanging it.
const PATIENCE: Duration = Duration::from_secs(20);

/// Small runs, an empty part, and bodies larger than the staging buffer, each with its own bytes.
fn burst() -> Vec<Bytes> {
    [4usize, 70_000, 3, 0, 200_000, 10, 1]
        .iter()
        .enumerate()
        .map(|(i, &len)| (0..len).map(|j| ((i * 31 + j) % 251) as u8).collect())
        .collect()
}

fn joined(parts: &[Bytes]) -> Vec<u8> {
    parts.concat()
}

/// Runs `send` while `far` reads, and checks `far` got exactly `want`.
async fn arrives(
    send: impl std::future::Future<Output = io::Result<()>>,
    far: &mut (impl AsyncRead + Unpin),
    want: &[u8],
    what: &str,
) {
    let mut got = vec![0u8; want.len()];
    let (sent, read) = citadel_io::time::timeout(PATIENCE, async {
        citadel_io::tokio::join!(send, far.read_exact(&mut got))
    })
    .await
    .unwrap_or_else(|_| panic!("{what}: the burst never arrived"));
    sent.unwrap_or_else(|err| panic!("{what}: write failed: {err}"));
    read.unwrap_or_else(|err| panic!("{what}: read failed: {err}"));
    assert!(got == want, "{what}: the bytes arrived changed");
}

/// `near`'s write half says whether it writes vectored, and delivers the burst under every way of
/// gathering.
async fn every_gather(
    near: GenericNetworkStream,
    far: &mut (impl AsyncRead + Unpin),
    vectored: bool,
    name: &str,
) {
    let (_read, mut write) = near.into_split();
    assert_eq!(write.is_write_vectored(), vectored, "{name} half");
    for gather in [Gather::Copy, Gather::Vectored, Gather::Chunks] {
        let mut parts = burst();
        let want = joined(&parts);
        let send = async {
            write_all_parts(&mut write, gather, &mut parts).await?;
            write.flush().await
        };
        arrives(send, far, &want, &format!("{name} half, {gather:?}")).await;
    }
}

/// The unsplit stream says whether it writes vectored, and delivers the burst written so.
async fn unsplit(
    mut near: GenericNetworkStream,
    far: &mut (impl AsyncRead + Unpin),
    vectored: bool,
    name: &str,
) {
    assert_eq!(near.is_write_vectored(), vectored, "{name}");
    let parts = burst();
    let want = joined(&parts);
    let send = async {
        write_all_vectored(&mut near, &parts).await?;
        near.flush().await
    };
    arrives(send, far, &want, &format!("{name} stream")).await;
}

#[test]
fn tcp_delivers_a_burst_whole_however_it_is_written() {
    run(async {
        let (near, mut far) = tcp_pair().await;
        every_gather(
            GenericNetworkStream::OrderedReliable(near),
            &mut far,
            true,
            "TCP",
        )
        .await;
        let (near, mut far) = tcp_pair().await;
        let near = GenericNetworkStream::OrderedReliable(near);
        unsplit(near, &mut far, true, "TCP").await;
    });
}

#[test]
fn tls_delivers_a_burst_whole_however_it_is_written() {
    run(async {
        let (near, mut far) = tls_pair().await;
        every_gather(near, &mut far, true, "TLS").await;
        let (near, mut far) = tls_pair().await;
        unsplit(near, &mut far, true, "TLS").await;
    });
}

#[test]
fn quic_delivers_a_burst_whole_however_it_is_written() {
    run(async {
        let (near, mut far, _open) = quic_pair().await;
        every_gather(near, &mut far, false, "QUIC").await;
        let (near, mut far, _open) = quic_pair().await;
        unsplit(near, &mut far, false, "QUIC").await;
    });
}

#[test]
fn webtransport_delivers_a_burst_whole_however_it_is_written() {
    run(async {
        let mut listener = webtransport_listener();
        let (mut far, near) = listener.connect().await;
        every_gather(near, &mut far, false, "WebTransport").await;
        let (mut far, near) = listener.connect().await;
        unsplit(near, &mut far, false, "WebTransport").await;
    });
}

#[test]
fn the_websocket_delivers_a_burst_whole_however_it_is_written() {
    run(async {
        let mut listener = websocket_listener().await;
        let (mut far, near) = listener.connect().await;
        every_gather(near, &mut far, false, "WebSocket").await;
        let (mut far, near) = listener.connect().await;
        unsplit(near, &mut far, false, "WebSocket").await;
    });
}

/// A transport that accepts nothing: every write returns 0 bytes taken.
struct TakesNothing;

impl AsyncWrite for TakesNothing {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(0))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl FrameSink for TakesNothing {}

#[test]
fn a_transport_that_takes_nothing_fails_the_write_instead_of_looping() {
    run(async {
        for gather in [Gather::Copy, Gather::Vectored, Gather::Chunks] {
            let err = write_all_parts(&mut TakesNothing, gather, &mut burst())
                .await
                .expect_err("a write that takes nothing reported success");
            assert_eq!(err.kind(), io::ErrorKind::WriteZero, "{gather:?}");
        }
    });
}

#[test]
fn an_empty_burst_writes_nothing_and_succeeds() {
    run(async {
        for gather in [Gather::Copy, Gather::Vectored, Gather::Chunks] {
            let mut empty = vec![Bytes::new(), Bytes::new()];
            write_all_parts(&mut TakesNothing, gather, &mut empty)
                .await
                .unwrap_or_else(|err| panic!("{gather:?}: {err}"));
        }
        let mut empty = vec![Bytes::new()];
        let taken = std::future::poll_fn(|cx| TakesNothing.poll_write_chunks(cx, &mut empty)).await;
        assert_eq!(taken.unwrap(), 0, "no chunk to write, nothing taken");
    });
}
