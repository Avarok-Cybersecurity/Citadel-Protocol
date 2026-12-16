//! A client-server channel read and written as a byte stream (`PeerByteStream`).
//!
//! - Backpressure: while a proxy stops carrying the client's bytes to the server, the client's
//!   writer is held (its write stays `Pending`) once the connection's send credit is spent, and
//!   what it got to write stays bounded; released, every byte reaches the server intact.
//! - Blocking `std::io::Read`/`Write` (`into_blocking`) from a `spawn_blocking` thread.
#![cfg(not(target_family = "wasm"))]

#[cfg(all(test, feature = "localhost-testing"))]
pub(crate) mod tests {
    use crate::byte_stream::{assert_same, payload, read_in, CHUNK, READS, WRITES};
    use citadel_io::tokio;
    use citadel_io::tokio::io::{AsyncReadExt, AsyncWriteExt};
    use citadel_io::tokio::net::{TcpListener, TcpStream};
    use citadel_io::tokio::sync::watch;
    use citadel_sdk::prefabs::client::single_connection::SingleClientServerConnectionKernel;
    use citadel_sdk::prefabs::client::ServerConnectionSettingsBuilder;
    use citadel_sdk::prelude::*;
    use citadel_sdk::test_common::server_info_reactive;
    use std::future::Future;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    /// Test value (PCND): what the writer tries to send, far past every window below.
    const TOTAL: usize = 96 * 1024 * 1024;
    /// Test bound (PCND): what a held writer may have written. The send credit, one chunk, the
    /// stream's 8 MiB flow window (`outbound_budget::STREAM_FLOW_WINDOW_BYTES`) and generous
    /// room for the two loopback socket buffers between the client and the stalled proxy.
    const HELD_BOUND: usize = SEND_CREDIT_BYTES + CHUNK + 8 * 1024 * 1024 + 16 * 1024 * 1024;

    /// A TCP proxy that stops reading every client's bytes while `stalled` holds.
    async fn stallable_proxy(upstream: SocketAddr, stalled: watch::Receiver<bool>) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                drop(tokio::spawn(stallable_link(
                    client,
                    upstream,
                    stalled.clone(),
                )));
            }
        }));
        addr
    }

    async fn stallable_link(
        client: TcpStream,
        upstream: SocketAddr,
        mut stalled: watch::Receiver<bool>,
    ) {
        let Ok(server) = TcpStream::connect(upstream).await else {
            return;
        };
        let (mut from_client, mut to_client) = client.into_split();
        let (mut from_server, mut to_server) = server.into_split();
        drop(tokio::spawn(async move {
            let _ = tokio::io::copy(&mut from_server, &mut to_client).await;
        }));
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            if stalled.wait_for(|s| !*s).await.is_err() {
                return;
            }
            match from_client.read(&mut buf).await {
                Ok(n) if n > 0 && to_server.write_all(&buf[..n]).await.is_ok() => {}
                _ => return,
            }
        }
    }

    /// Runs `client` on a client node signed in to a server whose handler is `server`, through
    /// `proxy` when it is given; a hang guard, not a latency assertion.
    /// The server's handler gets the channel itself, so it can read the client's messages as
    /// they were sent.
    pub(crate) async fn run_c2s<S, SFut, C, CFut>(
        server: S,
        client: C,
        proxy: Option<watch::Receiver<bool>>,
    ) where
        S: Fn(PeerChannel<StackedRatchet>) -> SFut + Send + Sync + 'static,
        SFut: Future<Output = Result<(), NetworkError>> + Send + Sync + 'static,
        C: FnOnce(PeerByteStream<StackedRatchet>) -> CFut + Send + 'static,
        CFut: Future<Output = Result<(), NetworkError>> + Send + 'static,
    {
        citadel_logging::setup_log();
        let (server_node, server_addr) = server_info_reactive::<_, _, StackedRatchet>(
            move |mut connection| server(connection.take_channel().unwrap()),
            |_| {},
        );
        let addr = match proxy {
            Some(stalled) => stallable_proxy(server_addr, stalled).await,
            None => server_addr,
        };
        let name = format!("bs_{}", &uuid::Uuid::new_v4().to_string()[..8]);
        let settings =
            ServerConnectionSettingsBuilder::<StackedRatchet, _>::credentialed_registration(
                addr,
                name.as_str(),
                name.as_str(),
                "password123",
                CertVerification::SelfSignedAccepted,
            )
            .with_udp_mode(UdpMode::Disabled)
            .build()
            .unwrap();
        let kernel =
            SingleClientServerConnectionKernel::new(settings, move |mut conn| async move {
                let stream = PeerByteStream::new(conn.take_channel().unwrap(), CHUNK)?;
                client(stream).await?;
                conn.shutdown_kernel().await
            });
        let client_node = citadel_sdk::test_common::node_builder()
            .with_link_manager(LinkManagerMode::Legacy)
            .with_stun_servers(citadel_sdk::test_common::LOCALHOST_STUN_SERVERS)
            .with_direct_path(citadel_sdk::prelude::DirectPathPolicy::CONSERVATIVE)
            .with_max_security_level(citadel_sdk::test_common::localhost_max_security_level())
            .build(kernel)
            .unwrap();
        let task = async move {
            tokio::select! {
                res = server_node => Err(NetworkError::msg(format!("server ended: {:?}", res.map(|_| ())))),
                res = client_node => res.map(|_| ()),
            }
        };
        citadel_io::time::runnable_timeout(Duration::from_secs(240), task)
            .await
            .expect("test timed out")
            .expect("the client finishes");
    }

    /// Waits until `written` has not moved for two seconds; false if it never stops by `limit`.
    async fn held(written: &AtomicUsize, limit: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + limit;
        let (mut last, mut still) = (usize::MAX, 0);
        while tokio::time::Instant::now() < deadline {
            let now = written.load(Ordering::SeqCst);
            still = if now == last { still + 1 } else { 0 };
            if still == 4 {
                return true;
            }
            last = now;
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        false
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_writer_whose_bytes_cannot_leave_is_held_within_the_credit() {
        let (stall, stalled) = watch::channel(false);
        let server = |channel: PeerChannel<StackedRatchet>| async move {
            let mut stream = PeerByteStream::new(channel, CHUNK)?;
            let got = read_in(&mut stream, TOTAL, READS).await?;
            assert_same(&got, &payload(TOTAL));
            stream.write_all(b"k").await?;
            stream.flush().await?;
            // Holds the connection open until the client is done with it.
            std::future::pending::<()>().await;
            Ok(())
        };
        let client = move |stream: PeerByteStream<StackedRatchet>| async move {
            let (mut rd, mut wr) = stream.into_split();
            let written = Arc::new(AtomicUsize::new(0));
            stall.send_replace(true);
            let counter = written.clone();
            let writer = tokio::spawn(async move {
                let data = payload(TOTAL);
                let mut at = 0;
                for size in WRITES.iter().cycle() {
                    if at == TOTAL {
                        break;
                    }
                    let n = wr.write(&data[at..(at + size).min(TOTAL)]).await?;
                    at += n;
                    let _ = counter.fetch_add(n, Ordering::SeqCst);
                }
                wr.flush().await?;
                Ok::<_, std::io::Error>(wr)
            });
            assert!(
                held(&written, Duration::from_secs(60)).await,
                "the writer was never held"
            );
            let at_hold = written.load(Ordering::SeqCst);
            println!("a held writer had written {at_hold} bytes (bound {HELD_BOUND})");
            assert!(
                at_hold <= HELD_BOUND,
                "a held writer wrote {at_hold} bytes, more than {HELD_BOUND}"
            );
            assert!(at_hold < TOTAL, "the writer was not held at all");
            stall.send_replace(false);
            let _wr = writer.await.expect("the writer task")?;
            let mut ack = [0u8; 1];
            rd.read_exact(&mut ack).await?;
            assert_eq!(&ack, b"k", "the server read every byte");
            Ok(())
        };
        run_c2s(server, client, Some(stalled)).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn blocking_read_and_write_from_a_blocking_thread() {
        const LEN: usize = 1024 * 1024 + 3;
        let server = |channel: PeerChannel<StackedRatchet>| async move {
            let (mut rd, mut wr) = PeerByteStream::new(channel, CHUNK)?.into_split();
            let _ = tokio::io::copy(&mut rd, &mut wr).await?;
            Ok(())
        };
        let client = |stream: PeerByteStream<StackedRatchet>| async move {
            let mut blocking = stream.into_blocking(tokio::runtime::Handle::current());
            let back = tokio::task::spawn_blocking(move || {
                use std::io::{Read, Write};
                let data = payload(LEN);
                for part in data.chunks(77_777) {
                    blocking.write_all(part)?;
                }
                blocking.flush()?;
                let mut back = vec![0u8; LEN];
                blocking.read_exact(&mut back)?;
                Ok::<_, std::io::Error>(back)
            })
            .await
            .expect("the blocking thread")?;
            assert_same(&back, &payload(LEN));
            Ok(())
        };
        run_c2s(server, client, None).await;
    }
}
