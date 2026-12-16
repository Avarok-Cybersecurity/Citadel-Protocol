//! How a primary stream splits (`citadel_stream`): which transports drop the lock, and that dropping
//! the writer still closes its direction gracefully while the reader keeps reading.

use super::citadel_stream::CitadelStream;
use super::frame_sink::{FrameSink, Gather};
use super::net::citadel_stream::{GenericReadHalf, GenericWriteHalf};
use super::net::{GenericNetworkListener, GenericNetworkStream};
use super::safe_split_stream;
use super::stream_conformance::Connect;
use super::stream_conformance_tests::{accept_one, run, webtransport_listener};
use citadel_io::tokio::io::{join, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use citadel_io::tokio::net::{TcpListener, TcpStream, UdpSocket};
use citadel_wire::exports::tokio_rustls::rustls::pki_types::ServerName;
use citadel_wire::exports::tokio_rustls::{TlsConnector, TlsStream};
use citadel_wire::quic::{QuicClient, QuicEndpointConnector, QuicServer, SELF_SIGNED_DOMAIN};
use std::sync::Arc;
use std::time::Duration;

/// Test bound: a close that never arrives fails the test instead of hanging it.
const PATIENCE: Duration = Duration::from_secs(10);

pub(super) async fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (near, far) = citadel_io::tokio::join!(TcpStream::connect(addr), listener.accept());
    (near.unwrap(), far.unwrap().0)
}

/// A TLS session over loopback with a self-signed server: (server end, client end).
pub(super) async fn tls_pair() -> (GenericNetworkStream, GenericNetworkStream) {
    let (server_tcp, client_tcp) = tcp_pair().await;
    let acceptor = citadel_wire::tls::create_server_self_signed_config()
        .unwrap()
        .tls_acceptor;
    let connector = TlsConnector::from(Arc::new(
        citadel_wire::quic::insecure::rustls_client_config(),
    ));
    let name = ServerName::try_from(SELF_SIGNED_DOMAIN).unwrap();
    let (server, client) = citadel_io::tokio::join!(
        acceptor.accept(server_tcp),
        connector.connect(name, client_tcp)
    );
    let secure =
        |tls: TlsStream<TcpStream>| GenericNetworkStream::OrderedReliableSecure(Box::new(tls));
    (
        secure(TlsStream::from(server.unwrap())),
        secure(TlsStream::from(client.unwrap())),
    )
}

/// Reads until the peer closes its direction, which must be a clean end of stream.
async fn read_to_clean_end(from: &mut (impl AsyncRead + Unpin)) -> Vec<u8> {
    let mut got = Vec::new();
    citadel_io::time::timeout(PATIENCE, from.read_to_end(&mut got))
        .await
        .expect("the writer's drop never closed its direction")
        .expect("the direction ended without a graceful close");
    got
}

/// A QUIC stream pair over loopback: (server end as a node holds it, client end, what keeps the
/// client's connection open).
pub(super) async fn quic_pair() -> (
    GenericNetworkStream,
    impl AsyncRead + AsyncWrite + Unpin,
    impl Sized,
) {
    let server =
        QuicServer::new_self_signed(UdpSocket::bind("127.0.0.1:0").await.unwrap()).unwrap();
    let addr = server.endpoint.local_addr().unwrap();
    let mut listener = GenericNetworkListener::from_quic_node(server, true).unwrap();
    let client = QuicClient::new_no_verify(UdpSocket::bind("127.0.0.1:0").await.unwrap()).unwrap();
    let dial = async {
        let (conn, mut send, recv) = client
            .connect_biconn(addr, SELF_SIGNED_DOMAIN)
            .await
            .unwrap();
        // A QUIC stream reaches the peer with its first bytes.
        send.write_all(b"open").await.unwrap();
        (conn, send, recv)
    };
    let ((conn, send, recv), mut near) = citadel_io::tokio::join!(dial, accept_one(&mut listener));
    let mut opened = [0u8; 4];
    near.read_exact(&mut opened).await.unwrap();
    (near, join(recv, send), (client, conn, listener))
}

/// Drops `near`'s writer and checks the far end sees a graceful close, then that `near`'s reader
/// still reads what the far end sends after it.
async fn writer_drop_closes_gracefully(
    near: GenericNetworkStream,
    far: &mut (impl AsyncRead + AsyncWrite + Unpin),
) {
    let (writer, mut reader) = safe_split_stream(near);
    drop(writer);
    assert!(read_to_clean_end(far).await.is_empty());
    far.write_all(b"still heard").await.unwrap();
    far.flush().await.unwrap();
    let mut got = [0u8; 11];
    citadel_io::time::timeout(PATIENCE, reader.get_mut().read_exact(&mut got))
        .await
        .expect("the reader stopped with the writer")
        .unwrap();
    assert_eq!(&got, b"still heard");
}

fn halves(stream: GenericNetworkStream) -> (GenericReadHalf, GenericWriteHalf) {
    stream.into_split()
}

#[test]
fn tcp_quic_and_webtransport_split_into_their_own_halves_without_a_lock() {
    run(async {
        let (near, _far) = tcp_pair().await;
        let tcp = halves(GenericNetworkStream::OrderedReliable(near));
        assert!(matches!(
            tcp,
            (GenericReadHalf::Tcp(_), GenericWriteHalf::Tcp(_))
        ));
        let (near, _far, _open) = quic_pair().await;
        let quic = halves(near);
        assert!(matches!(
            quic,
            (GenericReadHalf::Quic(..), GenericWriteHalf::Quic(..))
        ));
        let mut wt = webtransport_listener();
        let (_far, near) = wt.connect().await;
        assert!(matches!(
            halves(near),
            (
                GenericReadHalf::WebTransport(..),
                GenericWriteHalf::WebTransport(..)
            )
        ));
    });
}

#[test]
fn tls_stays_whole_behind_the_lock() {
    run(async {
        let (near, _far) = tls_pair().await;
        let tls = halves(near);
        assert!(matches!(
            tls,
            (GenericReadHalf::Locked(_), GenericWriteHalf::Locked(_))
        ));
    });
}

#[test]
fn dropping_the_tcp_writer_sends_a_fin_and_the_reader_reads_on() {
    run(async {
        let (near, mut far) = tcp_pair().await;
        writer_drop_closes_gracefully(GenericNetworkStream::OrderedReliable(near), &mut far).await;
    });
}

#[test]
fn dropping_the_tls_writer_sends_close_notify_and_the_reader_reads_on() {
    run(async {
        let (near, mut far) = tls_pair().await;
        writer_drop_closes_gracefully(near, &mut far).await;
    });
}

#[test]
fn dropping_the_quic_writer_finishes_the_stream_and_the_reader_reads_on() {
    run(async {
        let (near, mut far, _open) = quic_pair().await;
        writer_drop_closes_gracefully(near, &mut far).await;
    });
}

#[test]
fn dropping_the_webtransport_writer_finishes_the_stream_and_the_reader_reads_on() {
    run(async {
        let mut wt = webtransport_listener();
        let (mut far, near) = wt.connect().await;
        writer_drop_closes_gracefully(near, &mut far).await;
    });
}

#[test]
fn each_transport_takes_a_burst_of_several_buffers_as_it_can() {
    run(async {
        let gather = |stream: GenericNetworkStream| halves(stream).1.gather();
        let (near, _far) = tcp_pair().await;
        assert_eq!(
            gather(GenericNetworkStream::OrderedReliable(near)),
            Gather::Vectored
        );
        let (near, _far) = tls_pair().await;
        assert_eq!(gather(near), Gather::Vectored);
        let (near, _far, _open) = quic_pair().await;
        assert_eq!(gather(near), Gather::Chunks);
        let mut wt = webtransport_listener();
        let (_far, near) = wt.connect().await;
        assert_eq!(gather(near), Gather::Copy);
    });
}
