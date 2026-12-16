//! Writing a burst held in several buffers (`frame_sink`): every byte, in order, past short writes,
//! and large bodies handed to the transport without a copy.

use super::direct_frame_writer::{DirectFrameWriter, GATHER_MIN_LEN};
use super::direct_frame_writer_tests::{body, frames, local, obfuscators, packet, reference};
use super::frame_sink::{write_all_vectored, FrameSink, Gather};
use bytes::{Buf, Bytes};
use citadel_io::tokio;
use citadel_io::tokio::io::{AsyncWrite, AsyncWriteExt};
use std::io::IoSlice;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

/// A transport that takes at most `max_per_write` bytes per call and records what it took. Its
/// `gather` says how it takes several buffers; `Copy` leaves tokio's default vectored write, which
/// writes the first non-empty buffer only.
#[derive(Clone)]
struct ShortWriter {
    gather: Gather,
    max_per_write: usize,
    wire: Arc<Mutex<Vec<u8>>>,
    calls: Arc<Mutex<usize>>,
    /// The start of every buffer handed over, to tell a copied body from one passed as it is.
    seen: Arc<Mutex<Vec<usize>>>,
}

impl ShortWriter {
    fn new(gather: Gather, max_per_write: usize) -> Self {
        Self {
            gather,
            max_per_write,
            wire: Arc::default(),
            calls: Arc::default(),
            seen: Arc::default(),
        }
    }

    fn take(&self, bufs: &[&[u8]]) -> usize {
        *self.calls.lock().unwrap() += 1;
        let mut room = self.max_per_write;
        let mut wire = self.wire.lock().unwrap();
        for buf in bufs {
            self.seen.lock().unwrap().push(buf.as_ptr() as usize);
            let n = buf.len().min(room);
            wire.extend_from_slice(&buf[..n]);
            room -= n;
            if room == 0 {
                break;
            }
        }
        self.max_per_write - room
    }

    fn wire(&self) -> Vec<u8> {
        self.wire.lock().unwrap().clone()
    }
}

impl AsyncWrite for ShortWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Ok(self.take(&[buf])))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        if self.gather == Gather::Copy {
            let first = bufs.iter().find(|b| !b.is_empty()).map_or(&[][..], |b| b);
            return self.poll_write(cx, first);
        }
        let bufs: Vec<&[u8]> = bufs.iter().map(|b| &b[..]).collect();
        Poll::Ready(Ok(self.take(&bufs)))
    }

    fn is_write_vectored(&self) -> bool {
        self.gather == Gather::Vectored
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl FrameSink for ShortWriter {
    fn gather(&self) -> Gather {
        self.gather
    }

    fn poll_write_chunks(
        &mut self,
        _: &mut Context<'_>,
        chunks: &mut [Bytes],
    ) -> Poll<std::io::Result<usize>> {
        let bufs: Vec<&[u8]> = chunks.iter().map(|c| &c[..]).collect();
        let mut written = self.take(&bufs);
        let total = written;
        for chunk in chunks.iter_mut() {
            let n = chunk.len().min(written);
            chunk.advance(n);
            written -= n;
        }
        Poll::Ready(Ok(total))
    }
}

/// [`frames`] and frames whose bodies are written uncopied on a gathering transport.
fn mixed_frames() -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
    let mut mixed = frames();
    for i in 0..24u8 {
        let len = [
            GATHER_MIN_LEN - 1,
            GATHER_MIN_LEN,
            1150,
            4096,
            GATHER_MIN_LEN + 3,
        ][i as usize % 5];
        mixed.push((body(66, i), Some(body(len, i))));
        mixed.push((body(len + 66, i), None));
    }
    mixed
}

const GATHERS: [Gather; 3] = [Gather::Copy, Gather::Vectored, Gather::Chunks];

#[tokio::test]
async fn one_vectored_call_on_a_poll_write_transport_writes_only_the_prefix() {
    // How the old "vectored stall" lost frames: tokio's default vectored write writes the first
    // buffer and returns, so a frame given as [prefix, body] put only its prefix on the wire.
    let mut transport = ShortWriter::new(Gather::Copy, usize::MAX);
    let prefix = 3u32.to_be_bytes();
    let parts = [IoSlice::new(&prefix), IoSlice::new(b"abc")];
    let written = transport.write_vectored(&parts).await.unwrap();
    assert_eq!(written, 4);
    assert_eq!(transport.wire(), prefix);
}

#[tokio::test]
async fn the_vectored_loop_writes_every_byte_past_short_writes() {
    let parts: Vec<Bytes> = [&b""[..], &3u32.to_be_bytes(), b"abc", b"", &body(5000, 1)]
        .iter()
        .map(|p| Bytes::copy_from_slice(p))
        .collect();
    let expected: Vec<u8> = parts.concat();
    for gather in [Gather::Copy, Gather::Vectored] {
        for max_per_write in [1, 3, 4, 5, 7, 1000, usize::MAX] {
            let mut transport = ShortWriter::new(gather, max_per_write);
            write_all_vectored(&mut transport, &parts).await.unwrap();
            assert_eq!(
                transport.wire(),
                expected,
                "{gather:?}, {max_per_write} per write"
            );
        }
    }
}

#[tokio::test]
async fn the_wire_bytes_are_the_same_whichever_way_the_transport_gathers() {
    local(async {
        let frames = mixed_frames();
        for obfuscator in obfuscators() {
            for gather in GATHERS {
                for max_per_write in [usize::MAX, 4, 1000, 7] {
                    let transport = ShortWriter::new(gather, max_per_write);
                    let mut writer = DirectFrameWriter::new(transport.clone());
                    assert_eq!(writer.gather(), gather);
                    for (head, tail) in &frames {
                        let packet = packet(head, tail);
                        writer.write_packet(packet, &obfuscator).await.unwrap();
                    }
                    writer.flush().await.unwrap();
                    let wire = transport.wire();
                    assert!(
                        wire == reference(&frames, &obfuscator),
                        "{gather:?}, {max_per_write}"
                    );
                }
            }
        }
    })
    .await;
}

#[tokio::test]
async fn a_large_body_reaches_a_gathering_transport_uncopied() {
    local(async {
        let obfuscator = obfuscators().into_iter().next().unwrap();
        for gather in GATHERS {
            let transport = ShortWriter::new(gather, usize::MAX);
            let mut writer = DirectFrameWriter::new(transport.clone());
            let payload = Bytes::from(body(GATHER_MIN_LEN, 7));
            let start = payload.as_ptr() as usize;
            let packet = crate::proto::outbound_sender::OutboundPacket::Split {
                header: bytes::BytesMut::from(&body(66, 7)[..]),
                payload,
            };
            writer.write_packet(packet, &obfuscator).await.unwrap();
            writer.flush().await.unwrap();
            let passed_as_is = transport.seen.lock().unwrap().contains(&start);
            assert!(passed_as_is, "{gather:?}: the body was copied");
        }
    })
    .await;
}

#[tokio::test]
async fn a_large_body_leaves_with_what_is_staged_in_one_write_on_a_gathering_transport() {
    local(async {
        let obfuscator = obfuscators().into_iter().next().unwrap();
        for (gather, writes) in [
            (Gather::Copy, 3),
            (Gather::Vectored, 1),
            (Gather::Chunks, 1),
        ] {
            let transport = ShortWriter::new(gather, usize::MAX);
            let mut writer = DirectFrameWriter::new(transport.clone());
            for i in 0..8u8 {
                let tail = Some(body(1150, i));
                let packet = packet(&body(66, i), &tail);
                writer.write_packet(packet, &obfuscator).await.unwrap();
            }
            let large = Some(body(GATHER_MIN_LEN, 9));
            let packet = packet(&body(66, 9), &large);
            writer.write_packet(packet, &obfuscator).await.unwrap();
            writer.flush().await.unwrap();
            assert_eq!(*transport.calls.lock().unwrap(), writes, "{gather:?}");
        }
    })
    .await;
}
