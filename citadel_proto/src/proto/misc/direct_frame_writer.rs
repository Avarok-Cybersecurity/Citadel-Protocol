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
//! Writes go through `write_all` (`poll_write`), **not** `write_vectored`: quinn's QUIC
//! `poll_write_vectored` can return `Pending` under stream flow-control backpressure without
//! re-arming the task waker, which permanently stalled P2P transfers. `poll_write` is the
//! primitive every transport handles backpressure correctly with.

use crate::macros::ContextRequirements;
use crate::proto::outbound_sender::OutboundPacket;
use crate::proto::packet::HeaderObfuscator;
use bytes::{Bytes, BytesMut};
use citadel_io::tokio::io::{AsyncWrite, AsyncWriteExt};
use std::io;

use super::primary_frame::LEN_PREFIX_LEN;

/// The most bytes staged before they are written: four TLS records, and within the 64 KiB a
/// peer's reader takes in one read.
pub const STAGE_CAPACITY: usize = 64 * 1024;

/// Writes length-delimited frames to `W`, coalescing a burst into one write.
pub struct DirectFrameWriter<W: AsyncWrite + Unpin + ContextRequirements + 'static> {
    write: Option<W>,
    staged: BytesMut,
}

impl<W: AsyncWrite + Unpin + ContextRequirements + 'static> DirectFrameWriter<W> {
    pub fn new(write: W) -> Self {
        Self {
            write: Some(write),
            staged: BytesMut::with_capacity(STAGE_CAPACITY),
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
                self.stage_frame(&[], &body).await
            }
            OutboundPacket::Split {
                mut header,
                payload,
            } => {
                header_obfuscator.obfuscate_header(&mut header);
                self.stage_frame(&header, &payload).await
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
        self.stage_frame(&[], &body).await
    }

    /// Writes everything staged, then flushes the transport.
    pub async fn flush(&mut self) -> io::Result<()> {
        self.write_staged().await?;
        self.writer().flush().await
    }

    /// Stages `[len | head | tail]`. `tail` is written directly, uncopied, when the frame is
    /// larger than the staging buffer.
    async fn stage_frame(&mut self, head: &[u8], tail: &[u8]) -> io::Result<()> {
        let body_len = head.len() + tail.len();
        let prefix = u32::try_from(body_len)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame exceeds u32"))?
            .to_be_bytes();
        let frame_len = LEN_PREFIX_LEN + body_len;
        if self.staged.len() + frame_len > STAGE_CAPACITY {
            self.write_staged().await?;
        }
        self.staged.extend_from_slice(&prefix);
        self.staged.extend_from_slice(head);
        if frame_len > STAGE_CAPACITY {
            self.write_staged().await?;
            return self.writer().write_all(tail).await;
        }
        self.staged.extend_from_slice(tail);
        Ok(())
    }

    async fn write_staged(&mut self) -> io::Result<()> {
        if self.staged.is_empty() {
            return Ok(());
        }
        let Self { write, staged } = self;
        let write = write.as_mut().expect("DirectFrameWriter used after close");
        write.write_all(staged).await?;
        staged.clear();
        Ok(())
    }
}

impl<W: AsyncWrite + Unpin + ContextRequirements + 'static> Drop for DirectFrameWriter<W> {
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
