//! The coalescing frame writer: the same bytes as one write per buffer, in one write per burst.

use super::direct_frame_writer::{DirectFrameWriter, STAGE_CAPACITY};
use super::frame_sink::FrameSink;
use crate::proto::outbound_sender::OutboundPacket;
use crate::proto::packet::HeaderObfuscator;
use bytes::{Bytes, BytesMut};
use citadel_io::tokio;
use citadel_io::tokio::io::AsyncWrite;
use citadel_types::crypto::HeaderObfuscatorSettings;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

/// Records each `poll_write` it is given, accepting at most `max_per_write` bytes per call.
#[derive(Clone)]
struct Recorder {
    writes: Arc<Mutex<Vec<Vec<u8>>>>,
    max_per_write: usize,
}

impl Recorder {
    fn new(max_per_write: usize) -> Self {
        Self {
            writes: Arc::default(),
            max_per_write,
        }
    }

    fn calls(&self) -> usize {
        self.writes.lock().unwrap().len()
    }

    fn bytes(&self) -> Vec<u8> {
        self.writes.lock().unwrap().concat()
    }
}

impl AsyncWrite for Recorder {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let n = buf.len().min(self.max_per_write);
        self.writes.lock().unwrap().push(buf[..n].to_vec());
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl FrameSink for Recorder {}

/// The writer's drop spawns its shutdown, which a single-threaded build runs on a `LocalSet`.
pub(super) async fn local(test: impl std::future::Future<Output = ()>) {
    tokio::task::LocalSet::new().run_until(test).await
}

pub(super) fn obfuscators() -> [HeaderObfuscator; 2] {
    [
        HeaderObfuscator::new(true, HeaderObfuscatorSettings::Disabled),
        HeaderObfuscator::new(true, HeaderObfuscatorSettings::EnabledWithKey(0x5eed_c0de)),
    ]
}

pub(super) fn body(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(13) ^ seed)
        .collect()
}

/// A mix of frames: small and large, contiguous and split, and one larger than the staging buffer.
pub(super) fn frames() -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
    let mut frames = Vec::new();
    for i in 0..40u8 {
        frames.push((body(66 + i as usize, i), (i % 2 == 0).then(|| body(480, i))));
    }
    frames.push((body(70, 1), Some(body(STAGE_CAPACITY * 2 + 5, 2))));
    frames.push((body(4096, 3), None));
    frames.push((body(66, 4), Some(Vec::new())));
    frames
}

/// What the per-buffer writer put on the wire: prefix, obfuscated header, payload.
pub(super) fn reference(
    frames: &[(Vec<u8>, Option<Vec<u8>>)],
    obfuscator: &HeaderObfuscator,
) -> Vec<u8> {
    let mut wire = Vec::new();
    for (head, tail) in frames {
        let mut head = BytesMut::from(&head[..]);
        obfuscator.obfuscate_header(&mut head);
        let tail = tail.clone().unwrap_or_default();
        wire.extend_from_slice(&((head.len() + tail.len()) as u32).to_be_bytes());
        wire.extend_from_slice(&head);
        wire.extend_from_slice(&tail);
    }
    wire
}

pub(super) fn packet(head: &[u8], tail: &Option<Vec<u8>>) -> OutboundPacket {
    match tail {
        Some(tail) => OutboundPacket::Split {
            header: BytesMut::from(head),
            payload: Bytes::copy_from_slice(tail),
        },
        None => OutboundPacket::Contiguous(BytesMut::from(head)),
    }
}

#[tokio::test]
async fn the_wire_bytes_are_those_of_one_write_per_buffer() {
    local(async {
        for obfuscator in obfuscators() {
            for max_per_write in [usize::MAX, 1000, 7] {
                let recorder = Recorder::new(max_per_write);
                let mut writer = DirectFrameWriter::new(recorder.clone());
                let frames = frames();
                for (head, tail) in &frames {
                    writer
                        .write_packet(packet(head, tail), &obfuscator)
                        .await
                        .unwrap();
                }
                writer.flush().await.unwrap();
                assert_eq!(recorder.bytes(), reference(&frames, &obfuscator));
            }
        }
    })
    .await;
}

#[tokio::test]
async fn a_burst_of_small_frames_is_one_write() {
    local(async {
        let recorder = Recorder::new(usize::MAX);
        let mut writer = DirectFrameWriter::new(recorder.clone());
        let obfuscator = HeaderObfuscator::new(true, HeaderObfuscatorSettings::Disabled);
        for i in 0..33u8 {
            let tail = Some(body(480, i));
            writer
                .write_packet(packet(&body(66, i), &tail), &obfuscator)
                .await
                .unwrap();
        }
        assert_eq!(recorder.calls(), 0, "a frame was written before the flush");
        writer.flush().await.unwrap();
        assert_eq!(recorder.calls(), 1, "33 frames took more than one write");
    })
    .await;
}

#[tokio::test]
async fn a_frame_larger_than_the_buffer_writes_its_payload_uncopied() {
    local(async {
        let recorder = Recorder::new(usize::MAX);
        let mut writer = DirectFrameWriter::new(recorder.clone());
        let obfuscator = HeaderObfuscator::new(true, HeaderObfuscatorSettings::Disabled);
        let payload = body(STAGE_CAPACITY + 1, 9);
        writer
            .write_packet(packet(&body(66, 9), &Some(payload.clone())), &obfuscator)
            .await
            .unwrap();
        let writes = recorder.writes.lock().unwrap().clone();
        assert_eq!(writes.len(), 2, "prefix and header, then the payload");
        assert_eq!(writes[1], payload);
    })
    .await;
}

#[tokio::test]
async fn a_flush_barrier_writes_what_was_staged_before_it() {
    local(async {
        let recorder = Recorder::new(usize::MAX);
        let mut writer = DirectFrameWriter::new(recorder.clone());
        let obfuscator = HeaderObfuscator::new(true, HeaderObfuscatorSettings::Disabled);
        writer
            .write_packet(packet(&body(66, 1), &None), &obfuscator)
            .await
            .unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        writer
            .write_packet(OutboundPacket::Flush(tx), &obfuscator)
            .await
            .unwrap();
        rx.await.unwrap();
        assert_eq!(recorder.bytes().len(), 4 + 66);
    })
    .await;
}
