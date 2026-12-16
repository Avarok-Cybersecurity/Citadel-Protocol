//! A native node's datagrams over the unordered, zero-retransmit channel of a WebRTC connection.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Bytes, BytesMut};
use citadel_io::tokio::sync::mpsc;
use citadel_io::tokio_util::sync::PollSender;
use citadel_wire::udp_traversal::hole_punched_socket::TargettedSocketAddr;
use citadel_wire::udp_traversal::webrtc::RtcChannel;
use futures::{Sink, Stream};

use super::DatagramCitadelSocket;
use crate::error::NetworkError;

/// The address reported for a WebRTC channel, whose real ones ICE owns and may change.
pub(super) const NO_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);

pub struct RtcDatagrams(RtcChannel);

impl RtcDatagrams {
    pub(crate) fn new(channel: RtcChannel) -> Self {
        Self(channel)
    }
}

impl DatagramCitadelSocket for RtcDatagrams {
    type Sender = RtcDatagramSink;
    type Receiver = RtcDatagramStream;

    fn into_split(self) -> (Self::Sender, Self::Receiver) {
        let RtcChannel { sender, messages } = self.0;
        (
            RtcDatagramSink(PollSender::new(sender)),
            RtcDatagramStream(messages),
        )
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        Ok(NO_ADDR)
    }

    fn peer_addr(&self) -> TargettedSocketAddr {
        TargettedSocketAddr::new_invariant(NO_ADDR)
    }

    fn max_datagram_len(&self) -> Result<usize, NetworkError> {
        Ok(crate::proto::peer::webrtc_path::end::DATAGRAM_LEN)
    }

    /// ICE keeps its own path alive.
    fn needs_manual_ka(&self) -> bool {
        false
    }
}

pub struct RtcDatagramSink(PollSender<Vec<u8>>);

fn closed<E>(_: E) -> NetworkError {
    NetworkError::msg("the WebRTC datagram channel closed")
}

impl Sink<Bytes> for RtcDatagramSink {
    type Error = NetworkError;

    /// Ready once the link takes another datagram.
    fn poll_ready(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.get_mut().0.poll_reserve(cx).map_err(closed)
    }

    fn start_send(self: Pin<&mut Self>, item: Bytes) -> Result<(), Self::Error> {
        self.get_mut().0.send_item(item.into()).map_err(closed)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
}

pub struct RtcDatagramStream(mpsc::Receiver<Vec<u8>>);

impl Stream for RtcDatagramStream {
    type Item = Result<(BytesMut, SocketAddr), std::io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0
            .poll_recv(cx)
            // A `Vec` becomes a `BytesMut` without a copy.
            .map(|message| message.map(|bytes| Ok((BytesMut::from(Bytes::from(bytes)), NO_ADDR))))
    }
}
