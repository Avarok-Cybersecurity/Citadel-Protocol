//! [`CitadelStream`]: an ordered, reliable byte stream as the session uses it, split into the reader
//! and the writer that two tasks own. This is the one place that decides how a transport splits;
//! `safe_split_stream` and every transport the session carries go through it.
//!
//! `tokio::io::split` puts the whole stream behind one lock that every read and every write takes,
//! so the session's reader and its writer task (`link::writer_task`) met on that lock once per
//! frame each way. A transport whose two directions are already independent — a TCP socket, a QUIC
//! stream pair, a WebTransport stream pair — splits into those halves instead, and no lock is taken.
//!
//! A stream whose reading and writing share state cannot be split that way. TLS decrypts and
//! encrypts through one rustls session, and a read can queue a write (a key update, an alert);
//! the WebSocket answers pings from its reader and runs one framing state for both directions.
//! Those keep `tokio::io::split`, named here as [`split_behind_lock`], and so does any stream not
//! shown to have independent halves. (Driving TLS on one task would remove its lock too, but it
//! would put the reader and the writer on one task again, which is what the writer task exists to
//! avoid.)
//!
//! Either way, shutting the write half down is the graceful close it was before: a TCP FIN, a TLS
//! close_notify then FIN, a QUIC or WebTransport stream finish. The reader keeps reading after it.

use super::frame_sink::FrameSink;
use crate::macros::ContextRequirements;
use citadel_io::tokio::io::{AsyncRead, AsyncWrite};

/// An ordered, reliable byte stream that hands its reading and its writing to two owners.
pub trait CitadelStream: AsyncRead + AsyncWrite + Unpin + ContextRequirements + Sized {
    type ReadHalf: AsyncRead + Unpin + ContextRequirements;
    type WriteHalf: FrameSink + ContextRequirements;

    fn into_split(self) -> (Self::ReadHalf, Self::WriteHalf);
}

/// Implements [`CitadelStream`] with `tokio::io::split`: both halves share the stream behind a lock.
/// For streams whose directions share state, or are not known not to.
macro_rules! split_behind_lock {
    ($($stream:ty),+ $(,)?) => {$(
        impl $crate::proto::misc::citadel_stream::CitadelStream for $stream {
            type ReadHalf = citadel_io::tokio::io::ReadHalf<$stream>;
            type WriteHalf = citadel_io::tokio::io::WriteHalf<$stream>;

            fn into_split(self) -> (Self::ReadHalf, Self::WriteHalf) {
                citadel_io::tokio::io::split(self)
            }
        }

        impl $crate::proto::misc::frame_sink::FrameSink for citadel_io::tokio::io::WriteHalf<$stream> {}
    )+};
}

split_behind_lock!(citadel_io::tokio::io::DuplexStream);
// A WebRTC channel's two directions are independent, but it is not on the hot path; it keeps the
// lock until a measurement says otherwise.
#[cfg(not(target_family = "wasm"))]
split_behind_lock!(super::native_rtc_stream::RtcByteStream);
#[cfg(target_family = "wasm")]
split_behind_lock!(
    super::wasm_stream::WasmStream,
    super::wasm_stream_dc::WasmDataChannelStream,
);
