//! Framing for the primary outbound stream, one socket write per burst.
//!
//! Each packet is framed as `[u32-BE length | body]` (what
//! [`super::primary_frame::PrimaryFrameDecoder`] reads) and appended to a staging buffer;
//! nothing reaches the transport until [`DirectFrameWriter::flush`], which the outbound loop
//! calls once per drained burst. A burst of small frames therefore costs one `poll_write`
//! (one `sendto` on TCP, one TLS record per 16 KiB on TLS) instead of two or three per frame:
//! tokio-rustls seals a record per `poll_write`, and with TCP_NODELAY each raw TCP write is its
//! own syscall, so nothing below this writer coalesced them.
//!
//! The bytes on the wire are exactly the bytes the per-buffer writer produced: the same frames
//! in the same order; only how many writes carry them differs.
//!
//! The staging buffer holds at most [`STAGE_CAPACITY`] bytes. A frame that would overflow it
//! writes what is staged first; a frame larger than the whole buffer stages its prefix and
//! header and writes its payload directly, so a large payload is never copied.
//!
//! On a transport that takes several buffers in one write ([`Gather::Vectored`]: TCP, TLS) or
//! keeps `Bytes` chunks uncopied ([`Gather::Chunks`]: QUIC), a body of [`GATHER_MIN_LEN`] bytes or
//! more is not copied, and it leaves in the same write as what is staged before it: one vectored
//! write or one `write_chunks` call, where the copying path makes two writes. On QUIC that also
//! skips the copy quinn's `poll_write` makes of every byte it is given.
//!
//! A smaller body is copied into the staging buffer, as before. Gathering bodies down to 1 KiB was
//! measured against copying them (TCP and QUIC, 64 B to 16 KiB, 1 and 16 workers, 5 runs) and
//! changed nothing outside run-to-run noise: the copy is about 1% of a message's cost, and a
//! gathered body costs a second buffer in the write.
//!
//! Every write goes through a loop that advances past exactly what each call wrote
//! ([`super::frame_sink`]). An earlier note here said quinn's `poll_write_vectored` stalled QUIC
//! transfers by returning `Pending` without arming the waker; quinn 0.11 has no vectored write,
//! so the call reached tokio's default, which writes only the first buffer — here the 4-byte
//! prefix. A caller that took that as the whole frame lost the body, and the reader waited for it
//! forever. `frame_sink_tests` reproduces that and shows the loop writing the rest.

use crate::macros::ContextRequirements;
use crate::proto::outbound_sender::OutboundPacket;
use crate::proto::packet::HeaderObfuscator;
use bytes::{Bytes, BytesMut};
use citadel_io::tokio::io::AsyncWriteExt;
use std::io;

use super::frame_sink::{write_all_parts, FrameSink, Gather};
use super::primary_frame::LEN_PREFIX_LEN;

/// The most bytes staged before they are written: four TLS records, and within the 64 KiB a
/// peer's reader takes in one read.
pub const STAGE_CAPACITY: usize = 64 * 1024;

/// The smallest body written from its own buffer on a transport that gathers: one that does not
/// fit the staging buffer. A smaller one is copied into it.
pub const GATHER_MIN_LEN: usize = STAGE_CAPACITY;

/// Writes length-delimited frames to `W`, coalescing a burst into one write.
pub struct DirectFrameWriter<W: FrameSink + ContextRequirements + 'static> {
    write: Option<W>,
    gather: Gather,
    /// Prefixes, headers and small bodies, copied.
    staged: BytesMut,
    /// The burst so far when a body is written uncopied: staged runs and large bodies, in order.
    parts: Vec<Bytes>,
    parts_len: usize,
}

impl<W: FrameSink + ContextRequirements + 'static> DirectFrameWriter<W> {
    pub fn new(write: W) -> Self {
        Self {
            gather: write.gather(),
            write: Some(write),
            staged: BytesMut::with_capacity(STAGE_CAPACITY),
            parts: Vec::new(),
            parts_len: 0,
        }
    }

    #[inline]
    fn writer(&mut self) -> &mut W {
        self.write
            .as_mut()
            .expect("DirectFrameWriter used after close")
    }

    /// Frame a queued outbound packet. The header obfuscator cipher is applied in place to the
    /// header region first. The frame is staged; it reaches the transport at the next
    /// [`Self::flush`], or earlier only if the staging buffer fills.
    pub async fn write_packet(
        &mut self,
        packet: OutboundPacket,
        header_obfuscator: &HeaderObfuscator,
    ) -> io::Result<()> {
        match packet {
            OutboundPacket::Contiguous(buf) => {
                // `prepare_outbound` applies the cipher in place and freezes (no copy).
                let body = header_obfuscator.prepare_outbound(buf);
                self.stage_frame(&[], body).await
            }
            OutboundPacket::Split {
                mut header,
                payload,
            } => {
                header_obfuscator.obfuscate_header(&mut header);
                self.stage_frame(&header, payload).await
            }
            OutboundPacket::Flush(ack) => {
                // Flush-barrier: push everything staged before this marker to the socket, then signal.
                // BEST-EFFORT — a flush error on a closing socket is swallowed (returns Ok) so it can
                // never become the writer task's result and override the session's exit reason.
                let _ = self.flush().await;
                let _ = ack.send(());
                Ok(())
            }
        }
    }

    /// Frame an already-final body (e.g. the header-obfuscator key packet) without applying the
    /// cipher. Staged like any other frame.
    pub async fn write_raw_frame(&mut self, body: Bytes) -> io::Result<()> {
        self.stage_frame(&[], body).await
    }

    /// How this writer's transport takes a burst of several buffers.
    pub fn gather(&self) -> Gather {
        self.gather
    }

    /// Writes everything staged, then flushes the transport.
    pub async fn flush(&mut self) -> io::Result<()> {
        self.write_staged().await?;
        self.writer().flush().await
    }

    /// Stages `[len | head | tail]`. `tail` is not copied when the transport gathers and it is at
    /// least [`GATHER_MIN_LEN`] bytes, or when the frame is larger than the staging buffer.
    async fn stage_frame(&mut self, head: &[u8], tail: Bytes) -> io::Result<()> {
        let body_len = head.len() + tail.len();
        let prefix = u32::try_from(body_len)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame exceeds u32"))?
            .to_be_bytes();
        let frame_len = LEN_PREFIX_LEN + body_len;
        let gathered = self.gather != Gather::Copy && tail.len() >= GATHER_MIN_LEN;
        if !gathered && self.pending_len() + frame_len > STAGE_CAPACITY {
            self.write_staged().await?;
        }
        self.staged.extend_from_slice(&prefix);
        self.staged.extend_from_slice(head);
        if self.gather == Gather::Copy {
            if frame_len > STAGE_CAPACITY {
                self.write_staged().await?;
                return self.writer().write_all(&tail).await;
            }
            self.staged.extend_from_slice(&tail);
            return Ok(());
        }
        if !gathered {
            self.staged.extend_from_slice(&tail);
            return Ok(());
        }
        self.seal_staged();
        self.parts_len += tail.len();
        self.parts.push(tail);
        if self.pending_len() > STAGE_CAPACITY {
            self.write_staged().await?;
        }
        Ok(())
    }

    fn pending_len(&self) -> usize {
        self.parts_len + self.staged.len()
    }

    /// Ends the staged run as a part, so a body can follow it uncopied.
    fn seal_staged(&mut self) {
        if !self.staged.is_empty() {
            let run = self.staged.split().freeze();
            self.parts_len += run.len();
            self.parts.push(run);
        }
    }

    async fn write_staged(&mut self) -> io::Result<()> {
        if self.parts.is_empty() {
            if self.staged.is_empty() {
                return Ok(());
            }
            let Self { write, staged, .. } = self;
            let write = write.as_mut().expect("DirectFrameWriter used after close");
            write.write_all(staged).await?;
            staged.clear();
            return Ok(());
        }
        self.seal_staged();
        let Self {
            write,
            gather,
            parts,
            ..
        } = self;
        let write = write.as_mut().expect("DirectFrameWriter used after close");
        write_all_parts(write, *gather, parts).await?;
        self.parts.clear();
        self.parts_len = 0;
        // The runs written were split off the staging buffer; once the transport has let them go
        // the allocation is the buffer's alone again, and reserving reclaims it.
        if self.staged.capacity() < STAGE_CAPACITY / 2 {
            self.staged.reserve(STAGE_CAPACITY);
        }
        Ok(())
    }
}

impl<W: FrameSink + ContextRequirements + 'static> Drop for DirectFrameWriter<W> {
    fn drop(&mut self) {
        if let Some(mut write) = self.write.take() {
            // Gracefully shut down the write half (sends the TLS close_notify / TCP FIN /
            // QUIC stream finish) on a detached task so drop stays synchronous. Frames staged
            // but never flushed are not sent, as frames queued behind an unflushed TLS buffer
            // were not: the outbound loop flushes every burst before it waits again.
            let shutdown_future = async move {
                let _ = write.shutdown().await;
            };
            spawn!(shutdown_future);
        }
    }
}
