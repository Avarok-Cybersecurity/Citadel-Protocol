//! How a stream's write half takes a burst held in several buffers ([`Gather`]), and the loops
//! that write such a burst whole whatever each write call takes.
//!
//! A write call may take fewer bytes than it was offered, and a vectored one may take only part of
//! its first buffer: tokio's default `poll_write_vectored`, which every transport without a vectored
//! write inherits, writes the first non-empty buffer and nothing else. A frame written as
//! `[prefix, body]` over such a transport puts the 4-byte prefix on the wire and leaves the body
//! for the caller to write; a caller that took one vectored call as the whole frame dropped the
//! body, and the reader then waited forever for a frame that never completed. Both loops here
//! advance past exactly what was written and write the rest.

use bytes::{Buf, Bytes};
use citadel_io::tokio::io::{AsyncWrite, AsyncWriteExt};
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::task::{ready, Context, Poll};

/// How a write half takes a burst made of several buffers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gather {
    /// One buffer per write: a burst is copied into one buffer, then written.
    Copy,
    /// One `poll_write_vectored` call writes several buffers (`writev`).
    Vectored,
    /// The transport keeps `Bytes` chunks as they are, uncopied (quinn's `write_chunks`).
    Chunks,
}

/// The write half of a [`super::citadel_stream::CitadelStream`], as the frame writer drives it.
pub trait FrameSink: AsyncWrite + Unpin {
    /// How this half takes a burst of several buffers. A half that writes vectored is
    /// [`Gather::Vectored`]; any other copies, unless it overrides this.
    fn gather(&self) -> Gather {
        if self.is_write_vectored() {
            Gather::Vectored
        } else {
            Gather::Copy
        }
    }

    /// Writes a prefix of `chunks`, returning how many bytes it took: each chunk written whole is
    /// left empty, and a chunk written in part keeps what remains. Called only on a half whose
    /// [`Self::gather`] is [`Gather::Chunks`]; this default writes from the first non-empty chunk.
    fn poll_write_chunks(
        &mut self,
        cx: &mut Context<'_>,
        chunks: &mut [Bytes],
    ) -> Poll<io::Result<usize>> {
        poll_write_first_chunk(self, cx, chunks)
    }
}

/// Writes from the first non-empty chunk with one `poll_write`, advancing it past what was taken:
/// [`FrameSink::poll_write_chunks`] for a half that keeps no chunks.
pub(crate) fn poll_write_first_chunk<W: AsyncWrite + Unpin + ?Sized>(
    write: &mut W,
    cx: &mut Context<'_>,
    chunks: &mut [Bytes],
) -> Poll<io::Result<usize>> {
    let Some(chunk) = chunks.iter_mut().find(|chunk| !chunk.is_empty()) else {
        return Poll::Ready(Ok(0));
    };
    let written = ready!(Pin::new(write).poll_write(cx, chunk))?;
    chunk.advance(written);
    Poll::Ready(Ok(written))
}

/// The most buffers one vectored write is offered. `IOV_MAX` is 1024 on Linux and macOS; a burst
/// holds far fewer, and 64 keeps the slice array on the stack small.
pub(crate) const MAX_SLICES: usize = 64;

/// Writes every byte of `parts`, in order, as `gather` says the half takes them.
pub(crate) async fn write_all_parts<W: FrameSink>(
    write: &mut W,
    gather: Gather,
    parts: &mut [Bytes],
) -> io::Result<()> {
    match gather {
        Gather::Chunks => write_all_chunks(write, parts).await,
        Gather::Vectored | Gather::Copy => write_all_vectored(write, parts).await,
    }
}

/// Vectored writes until every part is written, past whatever each call leaves unwritten.
pub(crate) async fn write_all_vectored<W: AsyncWrite + Unpin>(
    write: &mut W,
    parts: &[Bytes],
) -> io::Result<()> {
    for batch in parts.chunks(MAX_SLICES) {
        let mut slices: [IoSlice<'_>; MAX_SLICES] =
            std::array::from_fn(|i| IoSlice::new(batch.get(i).map_or(&[][..], |part| part)));
        let mut unwritten = &mut slices[..batch.len()];
        IoSlice::advance_slices(&mut unwritten, 0);
        while !unwritten.is_empty() {
            let written = write.write_vectored(unwritten).await?;
            if written == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            IoSlice::advance_slices(&mut unwritten, written);
        }
    }
    Ok(())
}

/// Hands `parts` to the half as chunks until every one is written.
async fn write_all_chunks<W: FrameSink>(write: &mut W, parts: &mut [Bytes]) -> io::Result<()> {
    let mut first = 0;
    loop {
        while parts.get(first).is_some_and(Bytes::is_empty) {
            first += 1;
        }
        if first == parts.len() {
            return Ok(());
        }
        let unwritten = &mut parts[first..];
        let written = std::future::poll_fn(|cx| write.poll_write_chunks(cx, unwritten)).await?;
        if written == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
    }
}
