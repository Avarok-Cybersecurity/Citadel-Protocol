//! The frame writer over a real QUIC stream whose reader falls behind: `write_chunks` waits on the
//! stream's flow control, so the writer holds back without stalling, and nothing is lost.

use super::citadel_stream::CitadelStream;
use super::citadel_stream_tests::quic_pair;
use super::direct_frame_writer::DirectFrameWriter;
use super::frame_sink::{FrameSink, Gather};
use super::primary_frame::{PrimaryFrameDecoder, MAX_PRIMARY_FRAME_LEN};
use super::stream_conformance_tests::run;
use crate::proto::outbound_sender::OutboundPacket;
use crate::proto::packet::HeaderObfuscator;
use bytes::{Bytes, BytesMut};
use citadel_io::tokio::io::AsyncWrite;
use citadel_io::tokio_stream::StreamExt;
use citadel_io::tokio_util::codec::FramedRead;
use citadel_types::crypto::HeaderObfuscatorSettings;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

/// The receive window of a QUIC stream as citadel_wire configures it.
const STREAM_WINDOW: usize = 8 * 1024 * 1024;
/// Three windows of frames, so the writer must wait on the reader twice over.
const FRAMES: usize = 3 * STREAM_WINDOW / FRAME_BODY;
const FRAME_BODY: usize = 4096 + 66;
/// Every 16th frame's payload is past the staging buffer, so it is handed to quinn as a chunk.
const LARGE_PAYLOAD: usize = super::direct_frame_writer::GATHER_MIN_LEN + 4464;
/// Test bound: a stalled stream fails the test instead of hanging it.
const PATIENCE: Duration = Duration::from_secs(60);

/// A write half that counts the bytes its transport has taken.
struct Counted<W> {
    inner: W,
    taken: Arc<AtomicUsize>,
}

impl<W> Counted<W> {
    fn count(&self, n: io::Result<usize>) -> io::Result<usize> {
        let n = n?;
        let _ = self.taken.fetch_add(n, Ordering::Relaxed);
        Ok(n)
    }
}

impl<W: FrameSink> AsyncWrite for Counted<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let n = std::task::ready!(Pin::new(&mut this.inner).poll_write(cx, buf));
        Poll::Ready(this.count(n))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let n = std::task::ready!(Pin::new(&mut this.inner).poll_write_vectored(cx, bufs));
        Poll::Ready(this.count(n))
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl<W: FrameSink> FrameSink for Counted<W> {
    fn gather(&self) -> Gather {
        self.inner.gather()
    }

    fn poll_write_chunks(
        &mut self,
        cx: &mut Context<'_>,
        chunks: &mut [Bytes],
    ) -> Poll<io::Result<usize>> {
        let n = std::task::ready!(self.inner.poll_write_chunks(cx, chunks));
        Poll::Ready(self.count(n))
    }
}

fn frame(index: usize) -> (BytesMut, Bytes) {
    let header = BytesMut::from(&(index as u64).to_be_bytes().repeat(9)[..66]);
    let len = if index.is_multiple_of(16) {
        LARGE_PAYLOAD
    } else {
        FRAME_BODY - 66
    };
    let payload = Bytes::from(vec![(index % 251) as u8; len]);
    (header, payload)
}

/// Waits until the count stops growing, then returns it.
async fn settled(taken: &AtomicUsize) -> usize {
    let mut last = usize::MAX;
    loop {
        citadel_io::time::sleep(Duration::from_millis(250)).await;
        let now = taken.load(Ordering::Relaxed);
        if now == last {
            return now;
        }
        last = now;
    }
}

#[test]
fn a_slow_quic_reader_holds_the_writer_back_and_receives_every_frame() {
    run(async {
        let (near, far, _open) = quic_pair().await;
        let (_near_read, write_half) = near.into_split();
        let taken = Arc::new(AtomicUsize::new(0));
        let counted = Counted {
            inner: write_half,
            taken: taken.clone(),
        };
        let mut writer = DirectFrameWriter::new(counted);
        assert_eq!(writer.gather(), Gather::Chunks);

        let writing = citadel_io::tokio::task::spawn_local(async move {
            let obfuscator = HeaderObfuscator::new(true, HeaderObfuscatorSettings::Disabled);
            for index in 0..FRAMES {
                let (header, payload) = frame(index);
                let packet = OutboundPacket::Split { header, payload };
                writer.write_packet(packet, &obfuscator).await.unwrap();
                if index % 32 == 31 {
                    writer.flush().await.unwrap();
                }
            }
            writer.flush().await.unwrap();
            writer
        });

        // Nothing is read yet: the writer gets at most a window ahead, plus the burst in hand.
        let ahead = citadel_io::time::timeout(PATIENCE, settled(&taken))
            .await
            .unwrap();
        assert!(
            !writing.is_finished(),
            "the writer finished with nobody reading"
        );
        assert!(
            ahead > STREAM_WINDOW / 2,
            "the writer was held back early: {ahead}"
        );
        assert!(
            ahead <= STREAM_WINDOW + 4 * super::direct_frame_writer::STAGE_CAPACITY,
            "the writer ran {ahead} bytes ahead of a {STREAM_WINDOW} byte window"
        );

        // The reader catches up slowly; every frame arrives, whole and in order.
        let mut frames = FramedRead::new(far, PrimaryFrameDecoder::new(MAX_PRIMARY_FRAME_LEN));
        let read_all = async {
            for index in 0..FRAMES {
                let got = frames
                    .next()
                    .await
                    .expect("the stream ended early")
                    .unwrap();
                let (header, payload) = frame(index);
                assert_eq!(got.len(), header.len() + payload.len(), "frame {index}");
                assert!(
                    got[..66] == header[..] && got[66..] == payload[..],
                    "frame {index}"
                );
                if index % 512 == 0 {
                    citadel_io::time::sleep(Duration::from_millis(5)).await;
                }
            }
        };
        citadel_io::time::timeout(PATIENCE, read_all)
            .await
            .expect("the stream stalled");
        let _writer = citadel_io::time::timeout(PATIENCE, writing)
            .await
            .expect("the writer stalled")
            .unwrap();
    });
}
