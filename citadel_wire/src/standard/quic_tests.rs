use crate::quic::{
    QuicClient, QuicEndpointConnector, QuicEndpointListener, QuicServer, SELF_SIGNED_DOMAIN,
};
use crate::socket_helpers::is_ipv6_enabled;
use citadel_io::tokio;
use rstest::*;
use std::net::SocketAddr;

#[rstest]
#[case("127.0.0.1:0")]
#[case("[::1]:0")]
#[trace]
#[timeout(std::time::Duration::from_secs(5))]
#[tokio::test]
async fn test_quic(#[case] addr: SocketAddr) -> std::io::Result<()> {
    citadel_logging::setup_log();
    if addr.is_ipv6() && !is_ipv6_enabled() {
        log::trace!(target: "citadel", "Skipping IPv6 test since IPv6 is not enabled");
        return Ok(());
    }
    let mut server =
        QuicServer::new_self_signed(citadel_io::tokio::net::UdpSocket::bind(addr).await?).unwrap();
    let client_bind_addr = SocketAddr::from((addr.ip(), 0));
    let (start_tx, start_rx) = citadel_io::tokio::sync::oneshot::channel();
    let (end_tx, end_rx) = citadel_io::tokio::sync::oneshot::channel::<()>();
    let addr = server.endpoint.local_addr()?;

    let server = async move {
        log::trace!(target: "citadel", "Starting server @ {addr:?}");
        start_tx.send(()).unwrap();
        let (conn, _tx, mut rx) = server.next_connection().await.unwrap();
        let addr = conn.remote_address();
        log::trace!(target: "citadel", "RECV {:?} from {:?}", conn, addr);
        let buf = &mut [0u8; 3];
        rx.read(buf as &mut [u8]).await.unwrap();
        assert_eq!(buf, &[1, 2, 3]);
        end_tx.send(()).unwrap();
    };

    let client = async move {
        start_rx.await.unwrap();
        let client = QuicClient::new_no_verify(
            citadel_io::tokio::net::UdpSocket::bind(client_bind_addr)
                .await
                .unwrap(),
        )
        .unwrap();
        let res = client.connect_biconn(addr, SELF_SIGNED_DOMAIN).await;
        log::trace!(target: "citadel", "Client res: {res:?}");
        let (_conn, mut tx, _rx) = res.unwrap();
        tx.write_all(&[1, 2, 3]).await.unwrap();
        end_rx.await.unwrap();
    };

    let (_r0, _r1) = citadel_io::tokio::join!(server, client);
    Ok(())
}
