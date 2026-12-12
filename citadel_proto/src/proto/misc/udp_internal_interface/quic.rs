//! QUIC unreliable-datagram UDP transport (all P2P, and C2S when the primary stream is QUIC).

use super::UdpSplittable;
use crate::proto::traffic::meter::RouteMeter;
use bytes::{Bytes, BytesMut};
use citadel_io::{error, ErrorCode, NetworkError};
use citadel_wire::exports::{Connection, SendDatagramError};
use futures::{ready, Sink, Stream};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

impl UdpSplittable for QuicUdpSocketConnector {
    type Sink = QuicUdpSendHalf;
    type Stream = QuicUdpRecvHalf;

    fn split_sink_stream(self) -> (Self::Sink, Self::Stream) {
        (self.sink, self.stream)
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        Ok(self.local_addr)
    }
}

pub struct QuicUdpSocketConnector {
    sink: QuicUdpSendHalf,
    stream: QuicUdpRecvHalf,
    local_addr: SocketAddr,
}

/// Counts a P2P route's datagrams; `None` on a client-server connection.
type DatagramMeter = Option<RouteMeter>;

impl QuicUdpSocketConnector {
    /// Largest datagram the peer currently accepts, if datagrams are enabled on this connection.
    pub fn max_datagram_len(&self) -> Option<usize> {
        self.sink.sink.max_datagram_size()
    }

    pub(crate) fn remote_address(&self) -> SocketAddr {
        self.sink.sink.remote_address()
    }

    pub fn new(conn: Connection, local_addr: SocketAddr) -> Self {
        let addr = conn.remote_address();
        let conn_stream = conn.clone();
        let receiver = Box::pin(async_stream::try_stream! {
            loop {
                yield conn_stream.read_datagram()
                .await
                .map(|packet| (BytesMut::from(&packet[..]), addr))
                .map_err(|err| std::io::Error::other(err.to_string()))?;
            }
        });

        Self {
            sink: QuicUdpSendHalf {
                sink: conn,
                waiting: None,
                meter: None,
            },
            stream: QuicUdpRecvHalf {
                receiver,
                meter: None,
            },
            local_addr,
        }
    }

    /// Counts every datagram sent and received on this P2P route.
    pub(crate) fn metered(mut self, meter: RouteMeter) -> Self {
        self.sink.meter = Some(meter.clone());
        self.stream.meter = Some(meter);
        self
    }
}

pub(crate) struct QuicUdpSendHalf {
    sink: Connection,
    /// A datagram the connection had no room for yet.
    waiting: Option<WaitingDatagram>,
    meter: DatagramMeter,
}

pub(crate) struct QuicUdpRecvHalf {
    receiver: ReceiverStream,
    meter: DatagramMeter,
}

type WaitingDatagram =
    Pin<Box<dyn Future<Output = Result<(), SendDatagramError>> + Send + Sync + 'static>>;
type ReceiverStream =
    Pin<Box<dyn Stream<Item = Result<(BytesMut, SocketAddr), std::io::Error>> + Send + 'static>>;

impl QuicUdpSendHalf {
    fn poll_waiting(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), NetworkError>> {
        let Some(waiting) = self.waiting.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        let sent = ready!(waiting.as_mut().poll(cx));
        self.waiting = None;
        Poll::Ready(sent.map_err(|err| self.failed(err, 0)))
    }

    fn failed(&self, err: SendDatagramError, len: usize) -> NetworkError {
        match err {
            SendDatagramError::TooLarge => error!(
                ErrorCode::UdpDatagramTooLarge,
                len,
                self.sink.max_datagram_size().unwrap_or(0)
            ),
            other => NetworkError::generic(format!("{other:?}")),
        }
    }
}

impl Sink<Bytes> for QuicUdpSendHalf {
    type Error = NetworkError;

    /// Ready once the connection has put what it was given on the wire, but for a few kilobytes.
    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.poll_waiting(cx)
    }

    fn start_send(mut self: Pin<&mut Self>, item: Bytes) -> Result<(), Self::Error> {
        let len = item.len();
        if self.sink.datagram_send_buffer_space() >= len {
            self.sink
                .send_datagram(item)
                .map_err(|err| self.failed(err, len))?;
        } else if self.sink.max_datagram_size().is_some_and(|max| len > max) {
            return Err(self.failed(SendDatagramError::TooLarge, len));
        } else {
            let conn = self.sink.clone();
            self.waiting = Some(Box::pin(async move { conn.send_datagram_wait(item).await }));
        }
        if let Some(meter) = &self.meter {
            meter.sent(len);
        }
        Ok(())
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.poll_waiting(cx)
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
}

impl Stream for QuicUdpRecvHalf {
    type Item = Result<(BytesMut, SocketAddr), std::io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let next = self.receiver.as_mut().poll_next(cx);
        if let (Poll::Ready(Some(Ok((packet, _)))), Some(meter)) = (&next, &self.meter) {
            meter.received(packet.len());
        }
        next
    }
}
