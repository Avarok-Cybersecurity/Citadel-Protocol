//! The reattach frames on the wire, and reading a path's first frame.
//!
//! A reattach is the first frame a client sends on a fresh C2S path, before its header
//! obfuscator's key frame; the server's answer is the first frame it sends back. Both start with
//! [`MAGIC`], which no key frame begins with (that is a random or hashed 128-bit key), so a server
//! tells a reattach from an ordinary connect by its first frame alone. A frame is the primary
//! stream's own: a big-endian `u32` length, then the body.

use super::{Reattach, ReattachAnswer};
use crate::proto::misc::primary_frame::LEN_PREFIX_LEN;
use bytes::{Bytes, BytesMut};
use citadel_io::tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use citadel_io::NetworkError;
use citadel_user::serialization::SyncIO;
use std::io;

/// Opens every reattach frame and answer.
pub(crate) const MAGIC: &[u8; 16] = b"citadel-reattach";

/// The largest first frame a server reads before it knows what the path is for. A key frame is
/// under a header's length and a reattach a few hundred bytes, so this is far above either.
pub(crate) const MAX_FIRST_FRAME_LEN: usize = 4096;

/// What a path's first frame was.
#[derive(Debug)]
pub(crate) enum FirstFrame {
    /// A client reattaching a held session.
    Reattach(Reattach),
    /// Anything else, for the session to read again.
    Other(Preface),
}

/// What was read from a stream to tell a reattach from anything else, for the session to read
/// again before the rest of the stream.
#[derive(Debug, PartialEq)]
pub(crate) enum Preface {
    /// A whole first frame's body.
    Frame(BytesMut),
    /// Only the length prefix of a first frame too long to be a reattach. The session reads its
    /// body under the stream's own bound, as it reads every other frame.
    Prefix([u8; LEN_PREFIX_LEN]),
}

fn encode<T: serde::Serialize + serde::de::DeserializeOwned>(
    message: &T,
) -> Result<Bytes, NetworkError> {
    let body = message
        .serialize_to_vector()
        .map_err(|err| NetworkError::msg(err.into_string()))?;
    let mut frame = Vec::with_capacity(MAGIC.len() + body.len());
    frame.extend_from_slice(MAGIC);
    frame.extend_from_slice(&body);
    Ok(Bytes::from(frame))
}

fn decode<T: serde::Serialize + serde::de::DeserializeOwned>(
    body: &[u8],
) -> Option<Result<T, NetworkError>> {
    let rest = body.strip_prefix(MAGIC.as_slice())?;
    Some(
        T::deserialize_from_owned_vector(rest.to_vec())
            .map_err(|err| NetworkError::msg(err.into_string())),
    )
}

pub(crate) fn encode_reattach(frame: &Reattach) -> Result<Bytes, NetworkError> {
    encode(frame)
}

pub(crate) fn encode_answer(answer: &ReattachAnswer) -> Result<Bytes, NetworkError> {
    encode(answer)
}

/// Sorts a path's first frame. A frame that starts with [`MAGIC`] but does not decode is an error:
/// no other frame starts with it.
pub(crate) fn sort_first_frame(body: BytesMut) -> Result<FirstFrame, NetworkError> {
    match decode::<Reattach>(&body) {
        Some(frame) => frame.map(FirstFrame::Reattach),
        None => Ok(FirstFrame::Other(Preface::Frame(body))),
    }
}

/// Reads and sorts a path's first frame. One longer than [`MAX_FIRST_FRAME_LEN`] cannot be a
/// reattach, so only its length prefix is taken: refusing it here would refuse a frame the stream
/// itself accepts, and reading it whole would hold the path to a bound meant for a reattach.
pub(crate) async fn read_first_frame<S: AsyncRead + Unpin>(
    io: &mut S,
) -> Result<FirstFrame, NetworkError> {
    let mut prefix = [0u8; LEN_PREFIX_LEN];
    let _ = io.read_exact(&mut prefix).await.map_err(io_error)?;
    let len = u32::from_be_bytes(prefix) as usize;
    if len > MAX_FIRST_FRAME_LEN {
        return Ok(FirstFrame::Other(Preface::Prefix(prefix)));
    }
    let mut body = BytesMut::zeroed(len);
    let _ = io.read_exact(&mut body).await.map_err(io_error)?;
    sort_first_frame(body)
}

fn io_error(err: io::Error) -> NetworkError {
    NetworkError::generic(err.to_string())
}

/// Reads the server's answer to a reattach.
pub(crate) fn decode_answer(body: &[u8]) -> Result<ReattachAnswer, NetworkError> {
    decode(body).unwrap_or_else(|| Err(NetworkError::msg("the server did not answer the reattach")))
}

/// Reads exactly one frame of at most `max_len` bytes, and nothing after it, so whatever follows
/// is still the stream's to read.
pub(crate) async fn read_frame<S: AsyncRead + Unpin>(
    io: &mut S,
    max_len: usize,
) -> io::Result<BytesMut> {
    let mut prefix = [0u8; LEN_PREFIX_LEN];
    let _ = io.read_exact(&mut prefix).await?;
    let len = u32::from_be_bytes(prefix) as usize;
    if len > max_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("a first frame of {len} bytes exceeds the {max_len} byte maximum"),
        ));
    }
    let mut body = BytesMut::zeroed(len);
    let _ = io.read_exact(&mut body).await?;
    Ok(body)
}

/// Writes `body` as one frame and flushes it.
pub(crate) async fn write_frame<S: AsyncWrite + Unpin>(io: &mut S, body: &[u8]) -> io::Result<()> {
    let len = u32::try_from(body.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame too large"))?;
    io.write_all(&len.to_be_bytes()).await?;
    io.write_all(body).await?;
    io.flush().await
}
