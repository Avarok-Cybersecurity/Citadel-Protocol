//! Every native [`DatagramCitadelSocket`] carries datagrams both ways through the one trait, and
//! the enum the session holds behaves as the transport inside it.

use super::{
    DatagramCitadelSocket, QuicUdpSocketConnector, RawUdpSocketConnector, RtcDatagrams,
    UdpSplittableTypes,
};
use bytes::{Bytes, BytesMut};
use citadel_io::tokio::net::UdpSocket;
use citadel_io::tokio::sync::mpsc;
use citadel_io::ErrorCode;
use citadel_wire::quic::{
    insecure, QuicClient, QuicEndpointConnector, QuicServer, SELF_SIGNED_DOMAIN,
};
use citadel_wire::udp_traversal::webrtc::RtcChannel;
use futures::{SinkExt, StreamExt};
use std::collections::BTreeSet;
use std::time::Duration;

/// Test bound: a datagram that never arrives fails the test instead of hanging it.
const PATIENCE: Duration = Duration::from_secs(10);

fn datagram(i: u8) -> Bytes {
    Bytes::from(vec![i; 1 + i as usize * 7])
}

/// Sends 64 datagrams from `from` and checks `to` receives each of them (in any order).
async fn carries(from: &mut UdpSplittableTypes, to: &mut UdpSplittableTypes) {
    let from = std::mem::replace(from, placeholder());
    let to = std::mem::replace(to, placeholder());
    let (mut sender, _) = from.into_split();
    let (_, mut receiver) = to.into_split();
    let sent: BTreeSet<Vec<u8>> = (0..64u8).map(|i| datagram(i).to_vec()).collect();
    for i in 0..64u8 {
        sender.feed(datagram(i)).await.unwrap();
    }
    sender.flush().await.unwrap();
    let mut got = BTreeSet::new();
    while got.len() < sent.len() {
        let next = citadel_io::time::timeout(PATIENCE, receiver.next()).await;
        let (packet, _) = next.expect("a datagram was lost").unwrap().unwrap();
        got.insert(packet.to_vec());
    }
    assert_eq!(got, sent);
}

/// A WebRTC enum value with no channel behind it, to take another's place.
fn placeholder() -> UdpSplittableTypes {
    let (sender, _) = mpsc::channel(1);
    let (_, messages) = mpsc::channel(1);
    UdpSplittableTypes::WebRtc(RtcDatagrams::new(RtcChannel { sender, messages }))
}

async fn raw_pair() -> (UdpSplittableTypes, UdpSplittableTypes) {
    let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (a_addr, b_addr) = (a.local_addr().unwrap(), b.local_addr().unwrap());
    (
        UdpSplittableTypes::Raw(RawUdpSocketConnector::new(a, b_addr)),
        UdpSplittableTypes::Raw(RawUdpSocketConnector::new(b, a_addr)),
    )
}

async fn quic_pair() -> (UdpSplittableTypes, UdpSplittableTypes, impl Sized) {
    let server =
        QuicServer::new_self_signed(UdpSocket::bind("127.0.0.1:0").await.unwrap()).unwrap();
    let addr = server.endpoint.local_addr().unwrap();
    let client = QuicClient::new_no_verify(UdpSocket::bind("127.0.0.1:0").await.unwrap()).unwrap();
    let accept = async { server.endpoint.accept().await.unwrap().await.unwrap() };
    let dial = client.connect_biconn(addr, SELF_SIGNED_DOMAIN);
    let (server_conn, dialed) = citadel_io::tokio::join!(accept, dial);
    let (client_conn, send, recv) = dialed.unwrap();
    let client_addr = client.endpoint.local_addr().unwrap();
    (
        UdpSplittableTypes::Quic(QuicUdpSocketConnector::new(server_conn, addr)),
        UdpSplittableTypes::Quic(QuicUdpSocketConnector::new(client_conn, client_addr)),
        (server, client, send, recv),
    )
}

#[citadel_io::tokio::test]
async fn a_raw_socket_carries_datagrams_both_ways() {
    let (mut a, mut b) = raw_pair().await;
    assert!(
        a.needs_manual_ka(),
        "nothing keeps a raw socket's NAT binding open"
    );
    assert_eq!(
        a.max_datagram_len().unwrap(),
        crate::constants::RAW_UDP_SAFE_DATAGRAM_LEN
    );
    assert_eq!(a.peer_addr().send_address, b.local_addr().unwrap());
    let (mut a2, mut b2) = raw_pair().await;
    carries(&mut a, &mut b).await;
    carries(&mut b2, &mut a2).await;
}

#[citadel_io::tokio::test]
async fn quic_datagrams_carry_datagrams_both_ways() {
    let (mut server, mut client, _keep) = quic_pair().await;
    assert!(!server.needs_manual_ka(), "QUIC keeps its own path alive");
    assert!(server.max_datagram_len().unwrap() >= 1000);
    assert_eq!(server.peer_addr().send_address.port(), {
        let UdpSplittableTypes::Quic(c) = &client else {
            unreachable!()
        };
        c.local_addr().unwrap().port()
    });
    let (mut server2, mut client2, _keep2) = quic_pair().await;
    carries(&mut server, &mut client).await;
    carries(&mut client2, &mut server2).await;
}

#[citadel_io::tokio::test]
async fn a_webrtc_datagram_is_received_without_a_copy() {
    let (to_link, _link_rx) = mpsc::channel(4);
    let (link_tx, messages) = mpsc::channel(4);
    let socket = UdpSplittableTypes::WebRtc(RtcDatagrams::new(RtcChannel {
        sender: to_link,
        messages,
    }));
    assert!(!socket.needs_manual_ka(), "ICE keeps its own path alive");
    let (_, mut receiver) = socket.into_split();
    let message = vec![7u8; 900];
    let start = message.as_ptr();
    link_tx.send(message).await.unwrap();
    let (packet, _): (BytesMut, _) = receiver.next().await.unwrap().unwrap();
    assert_eq!(packet.as_ptr(), start, "the datagram was copied");
    assert_eq!(&packet[..], &[7u8; 900][..]);
}

#[citadel_io::tokio::test]
async fn a_quic_peer_without_datagrams_is_refused_a_datagram_socket() {
    let server =
        QuicServer::new_self_signed(UdpSocket::bind("127.0.0.1:0").await.unwrap()).unwrap();
    let addr = server.endpoint.local_addr().unwrap();
    let client = QuicClient::new_no_verify(UdpSocket::bind("127.0.0.1:0").await.unwrap()).unwrap();
    let mut no_datagrams = quinn::TransportConfig::default();
    no_datagrams.datagram_receive_buffer_size(None);
    let mut config = insecure::configure_client();
    config.transport_config(std::sync::Arc::new(no_datagrams));
    let accept = async { server.endpoint.accept().await.unwrap().await.unwrap() };
    let dial = client.connect_biconn_with(addr, SELF_SIGNED_DOMAIN, Some(config));
    let (server_conn, dialed) = citadel_io::tokio::join!(accept, dial);
    let _keep = dialed.unwrap();
    let socket = UdpSplittableTypes::Quic(QuicUdpSocketConnector::new(server_conn, addr));
    let err = socket
        .max_datagram_len()
        .expect_err("a peer that takes no datagrams was given a datagram size");
    assert_eq!(err.code(), ErrorCode::UdpDatagramsUnsupported);
}

#[citadel_io::tokio::test]
async fn a_webrtc_channel_has_no_socket_address_and_sends_through_its_link() {
    let (to_link, mut link_rx) = mpsc::channel(4);
    let (_link_tx, messages) = mpsc::channel(4);
    let socket = UdpSplittableTypes::WebRtc(RtcDatagrams::new(RtcChannel {
        sender: to_link,
        messages,
    }));
    let unspecified: std::net::SocketAddr = "0.0.0.0:0".parse().unwrap();
    assert_eq!(socket.local_addr().unwrap(), unspecified);
    assert_eq!(socket.peer_addr().send_address, unspecified);
    assert_eq!(socket.peer_addr().receive_address, unspecified);
    assert_eq!(
        socket.max_datagram_len().unwrap(),
        crate::proto::peer::webrtc_path::end::DATAGRAM_LEN
    );
    let (mut sender, _) = socket.into_split();
    sender.send(datagram(3)).await.unwrap();
    let sent = citadel_io::time::timeout(PATIENCE, link_rx.recv())
        .await
        .expect("the datagram never reached the link")
        .expect("the link closed");
    assert_eq!(&sent[..], &datagram(3)[..]);
}
