//! The listening side answers a dial while its ready signal is still settling.
//!
//! The non-initiator tells the dialler its listener is up with `DIRECT_READY`, a netbeam sync
//! that also waits out a start delay of half the relay's round trip plus up to a second. QUIC
//! does not answer a handshake until the listener accepts it, so an accept held behind that wait
//! stalls the dialler by as much again, and a slow relay pushed the whole upgrade past a call's
//! five-second wait for its UDP channel.
use super::*;
use citadel_io::tokio;
use citadel_io::tokio::net::UdpSocket;
use std::time::Duration;

/// Far longer than a loopback handshake, far shorter than the signal below.
const DIAL_BOUND: Duration = Duration::from_secs(5);
/// A ready signal slowed by the relay: it is still waiting when the dial arrives.
const SLOW_SIGNAL: Duration = Duration::from_secs(60);

fn liveness() -> PathLiveness {
    PathLiveness::new(Duration::from_secs(2), Duration::from_secs(10)).expect("valid liveness")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dial_is_answered_while_the_ready_signal_is_still_waiting() {
    let listening = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let listen_addr = listening.local_addr().expect("listen addr");
    let dialling = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let (listener, _) =
        p2p_listener_from_socket(listening, liveness(), listen_addr).expect("listener");

    let slow_ready = async {
        citadel_io::time::sleep(SLOW_SIGNAL).await;
        Ok(())
    };
    let accepted = tokio::spawn(accept_while_signalling(listener, slow_ready));

    let tls = Arc::new(citadel_wire::quic::insecure::rustls_client_config());
    let dialled = p2p_connect_from_socket(
        dialling,
        listen_addr,
        None,
        tls,
        liveness(),
        Some(DIAL_BOUND),
    )
    .await;
    assert!(
        dialled.is_ok(),
        "the dial was not answered within {DIAL_BOUND:?} while the ready signal waited: {:?}",
        dialled.err()
    );

    let accepted = citadel_io::time::timeout(DIAL_BOUND, accepted)
        .await
        .expect("the listener held the accepted connection behind the ready signal")
        .expect("accept task");
    if let Err(err) = accepted {
        panic!("the accept failed: {err}");
    }
}

#[tokio::test]
async fn a_failed_ready_signal_fails_the_accept() {
    let listening = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let listen_addr = listening.local_addr().expect("listen addr");
    let (listener, _) =
        p2p_listener_from_socket(listening, liveness(), listen_addr).expect("listener");
    let failed = async {
        Err(StageError::new(
            StageFailure::Signalling,
            "the relay went away",
        ))
    };
    let outcome = citadel_io::time::timeout(DIAL_BOUND, accept_while_signalling(listener, failed))
        .await
        .expect("a failed signal must not leave the accept waiting for a dial that never comes");
    assert!(outcome.is_err());
}
