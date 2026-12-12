use super::*;
use std::time::Duration;

#[test]
fn a_refusal_is_told_apart_from_other_receive_errors() {
    for kind in [
        io::ErrorKind::ConnectionRefused,
        io::ErrorKind::ConnectionReset,
    ] {
        assert!(is_refusal(&io::Error::from(kind)), "{kind:?}");
    }
    for kind in [
        io::ErrorKind::WouldBlock,
        io::ErrorKind::Interrupted,
        io::ErrorKind::TimedOut,
        io::ErrorKind::Other,
    ] {
        assert!(!is_refusal(&io::Error::from(kind)), "{kind:?}");
    }
}

/// What this operating system reports to a connected UDP socket whose peer port has nothing on
/// it. Run on every platform the SDK is built for, it is the evidence for [`is_refusal`].
#[citadel_io::tokio::test]
async fn a_closed_port_is_reported_as_a_refusal() {
    let closed = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = closed.local_addr().unwrap();
    drop(closed);
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(addr).await.unwrap();
    socket.send(b"anyone there?").await.unwrap();
    let mut buf = [0u8; 64];
    let got = citadel_io::tokio::time::timeout(Duration::from_secs(2), socket.recv(&mut buf))
        .await
        .expect("no error and no datagram within 2 s: this platform does not report a closed port");
    let err = got.expect_err("a closed port answered");
    assert!(
        is_refusal(&err),
        "a closed port was reported as {:?} (os error {:?}): {err}",
        err.kind(),
        err.raw_os_error()
    );
}
