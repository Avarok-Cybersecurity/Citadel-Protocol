//! [`WasmDataChannelStream`]: an ordered, reliable WebRTC channel as an async byte stream. Split
//! out of `wasm_stream.rs` to respect the file-size limit.
#![allow(unsafe_code)]

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll};

use citadel_io::tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use citadel_io::tokio::sync::mpsc::UnboundedReceiver;

use super::wasm_rtc_host::{RtcChannel, RtcChannelEvent, RtcChannelSender};
use crate::proto::peer::webrtc_path::end::RELIABLE_MESSAGE_LEN;

/// An ordered, reliable WebRTC channel as an async byte stream, over whichever
/// [`RtcHost`](super::wasm_rtc_host::RtcHost) opened it.
pub struct WasmDataChannelStream {
    sender: Rc<dyn RtcChannelSender>,
    events: UnboundedReceiver<RtcChannelEvent>,
    /// Bytes of the last message not yet read.
    pending: VecDeque<u8>,
    ended: Option<io::Result<()>>,
}

unsafe impl Send for WasmDataChannelStream {}
unsafe impl Sync for WasmDataChannelStream {}
impl Unpin for WasmDataChannelStream {}

impl WasmDataChannelStream {
    /// Wrap an open channel.
    pub fn new(channel: RtcChannel) -> Self {
        Self {
            sender: channel.sender,
            events: channel.events,
            pending: VecDeque::new(),
            ended: None,
        }
    }
}

impl Drop for WasmDataChannelStream {
    fn drop(&mut self) {
        self.sender.close();
    }
}

impl AsyncRead for WasmDataChannelStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.pending.is_empty() && this.ended.is_none() {
            match this.events.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(RtcChannelEvent::Message(bytes))) => this.pending.extend(bytes),
                Poll::Ready(Some(RtcChannelEvent::Error(err))) => {
                    this.ended = Some(Err(io::Error::other(err)))
                }
                Poll::Ready(Some(RtcChannelEvent::Closed)) | Poll::Ready(None) => {
                    this.ended = Some(Ok(()))
                }
            }
        }
        if !this.pending.is_empty() {
            let n = std::cmp::min(buf.remaining(), this.pending.len());
            let (front, back) = this.pending.as_slices();
            let from_front = std::cmp::min(n, front.len());
            buf.put_slice(&front[..from_front]);
            buf.put_slice(&back[..n - from_front]);
            this.pending.drain(..n);
            return Poll::Ready(Ok(()));
        }
        // EOF (`Ok` with nothing read) or the error, every time it is asked.
        Poll::Ready(match this.ended.as_ref() {
            Some(Err(err)) => Err(io::Error::new(err.kind(), err.to_string())),
            _ => Ok(()),
        })
    }
}

impl AsyncWrite for WasmDataChannelStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.ended.is_some() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "stream closed",
            )));
        }
        let part = &buf[..buf.len().min(RELIABLE_MESSAGE_LEN)];
        self.sender.send(part)?;
        Poll::Ready(Ok(part.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.sender.close();
        Poll::Ready(Ok(()))
    }
}
