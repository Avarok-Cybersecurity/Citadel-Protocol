//! A native node's datagrams over the unordered, zero-retransmit channel of a WebRTC connection.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Bytes, BytesMut};
use citadel_io::tokio::sync::mpsc;
use citadel_io::tokio::sync::mpsc::error::TrySendError;
use citadel_wire::udp_traversal::webrtc::RtcChannel;
use futures::{Sink, Stream};

use super::UdpSplittable;
use crate::error::NetworkError;

/// The address reported for a WebRTC channel, whose real ones ICE owns and may change.
pub(super) const NO_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);

pub struct RtcDatagrams(RtcChannel);

impl RtcDatagrams {
    pub(crate) fn new(channel: RtcChannel) -> Self {
        Self(channel)
    }
}

impl UdpSplittable for RtcDatagrams {
    type Sink = RtcDatagramSink;
    type Stream = RtcDatagramStream;

    fn split_sink_stream(self) -> (Self::Sink, Self::Stream) {
        let RtcChannel { sender, messages } = self.0;
        (RtcDatagramSink(sender), RtcDatagramStream(messages))
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        Ok(NO_ADDR)
    }
}

pub(crate) struct RtcDatagramSink(mpsc::Sender<Vec<u8>>);

impl Sink<Bytes> for RtcDatagramSink {
    type Error = NetworkError;

    fn poll_ready(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    /// Sheds the datagram when the channel is behind, as a full UDP socket buffer does.
    fn start_send(self: Pin<&mut Self>, item: Bytes) -> Result<(), Self::Error> {
        match self.0.try_send(item.into()) {
            Ok(()) | Err(TrySendError::Full(_)) => Ok(()),
            Err(TrySendError::Closed(_)) => {
                Err(NetworkError::msg("the WebRTC datagram channel closed"))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
}

pub(crate) struct RtcDatagramStream(mpsc::Receiver<Vec<u8>>);

impl Stream for RtcDatagramStream {
    type Item = Result<(BytesMut, SocketAddr), std::io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0
            .poll_recv(cx)
            .map(|message| message.map(|bytes| Ok((BytesMut::from(&bytes[..]), NO_ADDR))))
    }
}
