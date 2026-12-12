//! A native node's ordered, reliable WebRTC channel as an async byte stream.

use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use bytes::{Buf, Bytes};
use citadel_io::tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use citadel_io::tokio::sync::mpsc::Receiver;
use citadel_io::tokio_util::sync::PollSender;
use citadel_wire::udp_traversal::webrtc::RtcChannel;

use crate::proto::peer::webrtc_path::end::RELIABLE_MESSAGE_LEN;

/// Dropping it closes the channel, once what was written has gone out.
pub(crate) struct RtcByteStream {
    sender: PollSender<Vec<u8>>,
    messages: Receiver<Vec<u8>>,
    /// What is left of the message being read.
    unread: Bytes,
}

impl RtcByteStream {
    pub(crate) fn new(channel: RtcChannel) -> Self {
        Self {
            sender: PollSender::new(channel.sender),
            messages: channel.messages,
            unread: Bytes::new(),
        }
    }
}

impl AsyncRead for RtcByteStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.unread.is_empty() {
            match ready!(this.messages.poll_recv(cx)) {
                Some(message) => this.unread = message.into(),
                None => return Poll::Ready(Ok(())),
            }
        }
        let len = buf.remaining().min(this.unread.len());
        buf.put_slice(&this.unread[..len]);
        this.unread.advance(len);
        Poll::Ready(Ok(()))
    }
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "the WebRTC channel closed")
}

impl AsyncWrite for RtcByteStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.sender.poll_reserve(cx)).map_err(|_| closed())?;
        let part = &buf[..buf.len().min(RELIABLE_MESSAGE_LEN)];
        this.sender.send_item(part.to_vec()).map_err(|_| closed())?;
        Poll::Ready(Ok(part.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().sender.close();
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
#[path = "native_rtc_stream_tests.rs"]
mod tests;
