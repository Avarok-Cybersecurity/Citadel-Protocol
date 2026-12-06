//! WASM `UdpSplittableTypes`: an unordered, zero-retransmit WebRTC DataChannel (the browser
//! equivalent of UDP datagrams).

use super::{UdpSink, UdpSplittable, UdpStream};
use crate::proto::misc::wasm_rtc_host::{RtcChannel, RtcChannelEvent, RtcChannelSender};
use bytes::{Bytes, BytesMut};
use citadel_io::tokio::sync::mpsc::UnboundedReceiver;
use citadel_io::NetworkError;
use citadel_wire::udp_traversal::hole_punched_socket::TargettedSocketAddr;
use futures::{Sink, Stream};
use std::net::SocketAddr;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll};

/// SCTP caps a single DataChannel message; anything at or below this is delivered as one unit.
pub(crate) const WEBRTC_MAX_DATAGRAM_LEN: usize = u16::MAX as usize;

// `pub` for the same reason as the native variant: it is surfaced by the public `PlatformOps`
// trait and a crate-private type cannot leak through a public interface (E0446).
pub enum UdpSplittableTypes {
    WebRtc(WebRtcDataChannelConnector),
}

impl UdpSplittableTypes {
    pub fn split(self) -> (Box<dyn UdpSink>, Box<dyn UdpStream>) {
        match self {
            Self::WebRtc(dc) => {
                let (sink, stream) = dc.split_sink_stream();
                (Box::new(sink), Box::new(stream))
            }
        }
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        match self {
            Self::WebRtc(dc) => dc.local_addr(),
        }
    }

    pub fn peer_addr(&self) -> TargettedSocketAddr {
        match self {
            Self::WebRtc(dc) => dc.peer_addr,
        }
    }

    /// WebRTC DataChannels don't need manual keep-alives (ICE handles it).
    pub(crate) fn needs_manual_ka(&self) -> bool {
        false
    }

    pub(crate) fn max_datagram_len(&self) -> Result<usize, NetworkError> {
        Ok(WEBRTC_MAX_DATAGRAM_LEN)
    }
}

/// An unordered, zero-retransmit WebRTC channel (the browser equivalent of UDP datagrams), over
/// whichever `RtcHost` opened it.
pub struct WebRtcDataChannelConnector {
    sink: DataChannelSink,
    stream: DataChannelStream,
    local_addr: SocketAddr,
    peer_addr: TargettedSocketAddr,
}

// SAFETY: WASM is single-threaded; the channel's handles are !Send but can never
// actually cross threads.
#[allow(unsafe_code)]
unsafe impl Send for WebRtcDataChannelConnector {}
#[allow(unsafe_code)]
unsafe impl Sync for WebRtcDataChannelConnector {}

impl WebRtcDataChannelConnector {
    /// Create from an open channel (see `RtcPeer::open_channel`).
    pub fn new(
        channel: RtcChannel,
        local_addr: SocketAddr,
        peer_addr: TargettedSocketAddr,
    ) -> Self {
        Self {
            sink: DataChannelSink {
                sender: channel.sender.clone(),
            },
            stream: DataChannelStream {
                events: channel.events,
                peer_addr: peer_addr.send_address,
                ended: false,
                _sender: channel.sender,
            },
            local_addr,
            peer_addr,
        }
    }
}

impl UdpSplittable for WebRtcDataChannelConnector {
    type Sink = DataChannelSink;
    type Stream = DataChannelStream;

    fn split_sink_stream(self) -> (Self::Sink, Self::Stream) {
        (self.sink, self.stream)
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        Ok(self.local_addr)
    }
}

pub(crate) struct DataChannelSink {
    sender: Rc<dyn RtcChannelSender>,
}

// SAFETY: WASM is single-threaded.
#[allow(unsafe_code)]
unsafe impl Send for DataChannelSink {}
#[allow(unsafe_code)]
unsafe impl Sync for DataChannelSink {}

pub(crate) struct DataChannelStream {
    events: UnboundedReceiver<RtcChannelEvent>,
    peer_addr: SocketAddr,
    ended: bool,
    /// The channel stays open while either half lives.
    _sender: Rc<dyn RtcChannelSender>,
}

// SAFETY: WASM is single-threaded.
#[allow(unsafe_code)]
unsafe impl Send for DataChannelStream {}
#[allow(unsafe_code)]
unsafe impl Sync for DataChannelStream {}

impl Sink<Bytes> for DataChannelSink {
    type Error = NetworkError;

    fn poll_ready(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn start_send(self: Pin<&mut Self>, item: Bytes) -> Result<(), Self::Error> {
        self.sender
            .send(&item)
            .map_err(|e| NetworkError::generic(e.to_string()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.sender.close();
        Poll::Ready(Ok(()))
    }
}

impl Stream for DataChannelStream {
    type Item = Result<(BytesMut, SocketAddr), std::io::Error>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.ended {
            return Poll::Ready(None);
        }
        match this.events.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(RtcChannelEvent::Message(data))) => {
                Poll::Ready(Some(Ok((BytesMut::from(&data[..]), this.peer_addr))))
            }
            Poll::Ready(Some(RtcChannelEvent::Error(err))) => {
                this.ended = true;
                Poll::Ready(Some(Err(std::io::Error::other(err))))
            }
            Poll::Ready(Some(RtcChannelEvent::Closed)) | Poll::Ready(None) => {
                this.ended = true;
                Poll::Ready(None)
            }
        }
    }
}
