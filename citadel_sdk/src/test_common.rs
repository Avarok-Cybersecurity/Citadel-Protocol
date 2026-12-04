//! Testing Utilities for Citadel Protocol
//!
//! This module provides common utilities and helpers for testing Citadel Protocol
//! components. It includes functions for setting up test servers, managing test
//! barriers, and performing common assertions.
//!
//! # Features
//! - Test server creation and configuration
//! - Synchronization barriers for multi-peer tests
//! - UDP mode testing utilities
//! - P2P connection testing helpers
//! - Local test peer management
//!
//! # Example
//! ```rust
//! use citadel_sdk::test_common::*;
//! use citadel_sdk::prelude::*;
//!
//! async fn test_server() {
//!     // Create a test server with default settings
//!     let (server_future, addr) = server_info::<StackedRatchet>();
//!
//!     // Run server and handle connections
//!     server_future.await.expect("Server failed to start");
//! }
//! ```
//!
//! # Important Notes
//! - Most functionality requires "localhost-testing" feature
//! - Test barriers help coordinate multi-peer tests
//! - UDP assertions verify connection modes
//! - P2P assertions validate peer connections
//!
//! # Related Components
//! - [`DefaultNodeBuilder`]: Server configuration builder
//! - [`EmptyKernel`]: Basic test server kernel
//! - [`UdpMode`]: UDP connection configuration
//! - [`PeerConnectSuccess`]: Peer connection validation
//!

#![allow(missing_docs, unused_imports)]
#![doc(hidden)]
use crate::prefabs::server::client_connect_listener::ClientConnectListenerKernel;
use crate::prefabs::server::empty::EmptyKernel;
use crate::prefabs::ClientServerRemote;
use crate::prelude::results::PeerConnectSuccess;
use crate::prelude::*;
use futures::Future;
use std::net::SocketAddr;
use std::str::FromStr;
use std::time::Duration;

/// STUN servers for nodes under test: three loopback endpoints nothing answers on. The STUN list
/// is required configuration; under `localhost-testing` no STUN server is ever contacted.
pub const LOCALHOST_STUN_SERVERS: [&str; 3] =
    ["127.0.0.1:3478", "127.0.0.1:3479", "127.0.0.1:3480"];

/// STUN servers for browser nodes under test, answered by the `wasm_test_server` example. A
/// browser hands its node's STUN servers to its ICE agent whatever the build's features, and an
/// unanswered server holds ICE gathering (which completes before the offer is sent) for the
/// agent's whole STUN timeout, about 40 s a side; so a browser test must be given servers that
/// answer.
pub const BROWSER_STUN_SERVERS: [&str; 3] =
    ["127.0.0.1:25530", "127.0.0.1:25531", "127.0.0.1:25532"];

/// The maximum security level of nodes under test. A node requires one and there is no
/// default; this one is the highest level any test builds a link at (`Custom(10)`, the browser
/// pair's), so every test keeps the levels it used before nodes had a maximum.
pub fn localhost_max_security_level() -> citadel_types::crypto::MaxSecurityLevel {
    citadel_types::crypto::MaxSecurityLevel::new(SecurityLevel::Custom(10))
        .expect("Custom(10) is a level a ratchet can carry")
}

/// The RE-VFS keys of clients under test: each account's key from one fixed root, as an
/// application derives them from the account's seed. A node has no key unless it is given a
/// source, so a test that stores objects passes this one.
pub fn localhost_revfs_keys() -> impl crate::prelude::RevfsKeySource {
    const TEST_ROOT: [u8; 32] = [0x5e; 32];
    |cid: u64| crate::prelude::RevfsKey::derive(&TEST_ROOT, "localhost", cid).ok()
}

/// The path policy of servers under test: the owner's order (Direct, PeerRelay, Turn,
/// ServerRelay), every path enabled for every class. A server requires a policy and there is no
/// default; this one keeps the attempt timeouts the campaign used before policies existed (30 s
/// per path), so tests written against that schedule still hold.
pub fn localhost_path_policy() -> PathPolicy {
    let rules = PathKind::ALL
        .into_iter()
        .map(|kind| PathRule {
            kind,
            enabled: true,
            attempt_timeout: Duration::from_secs(30),
            cost_weight: 1,
            classes: PathClasses::ALL,
        })
        .collect();
    PathPolicy::new(rules, PathClasses::NONE).expect("the test policy is valid")
}

/// The limits of servers under test. Every client of a test dials from the one loopback address
/// and many tests start dozens of clients at once, so the per-address limit is the total; both
/// are far above any suite's concurrency. Legacy registration is taken (suites exercise it),
/// with as many concurrent hashes as the largest suite registers at once. The queue limits are
/// the per-stream bound clients use (`outbound_budget::MAX_QUEUED_OUTBOUND_BYTES`, 256 MiB) and
/// four of them in all (1 GiB), which no suite's transfers approach. The total is a `const` so a
/// value past a 32-bit `usize` (wasm32) fails to compile under `cargo check` too.
pub fn localhost_server_limits() -> ServerLimits {
    const CONNECTIONS: usize = 1024;
    const QUEUED_PER_STREAM: usize = 256 * 1024 * 1024;
    const QUEUED_TOTAL: usize = 4 * QUEUED_PER_STREAM;
    let nonzero = |n: usize| std::num::NonZeroUsize::new(n).expect("a positive test limit");
    ServerLimits {
        provisional_per_ip: nonzero(CONNECTIONS),
        provisional_total: nonzero(CONNECTIONS),
        legacy_registration: LegacyRegistration::Accepted {
            concurrent_hashes: nonzero(64),
        },
        outbound_queued_per_stream: nonzero(QUEUED_PER_STREAM),
        outbound_queued_total: nonzero(QUEUED_TOTAL),
    }
}

/// The keep-alive policy of servers under test, passed explicitly in place of
/// `KeepAlivePolicy::DEFAULT_SERVER`: a 15-minute interval, 45 minutes to time out. Suites hold
/// clients idle across long steps (debugger pauses, slow CI, deliberate waits), and under the
/// default's timeout such a client would be released mid-test, which would read as an
/// unrelated failure. The policy itself is tested with short values of its own.
pub fn localhost_keep_alive() -> KeepAlivePolicy {
    KeepAlivePolicy::new(
        std::time::Duration::from_secs(15 * 60),
        std::time::Duration::from_secs(45 * 60),
    )
    .expect("the test policy is valid")
}

/// What servers under test hold for an away group member: room for every test's offline
/// traffic; the bounds themselves are tested with their own.
pub fn localhost_group_mail_limits() -> GroupMailLimits {
    let nonzero = |n: usize| std::num::NonZeroUsize::new(n).expect("a positive test limit");
    GroupMailLimits {
        max_age: std::time::Duration::from_secs(3600),
        max_messages: nonzero(10_000),
        max_bytes: nonzero(256 * 1024 * 1024),
    }
}

/// The link policy of managed nodes under test. `LinkPolicy` has no defaults, so every bound is
/// explicit. The values are the campaign's own (2 s first retry, 60 s cap, 5 s rearm floor), so
/// the two modes are timed alike, and the reattach grace is the owner's 5 minutes (Q2).
pub fn localhost_link_policy() -> LinkPolicy {
    let s = Duration::from_secs;
    LinkPolicy {
        heal: HealPolicy {
            backoff: Backoff {
                first_wait: s(2),
                factor: 2,
                max_wait: s(60),
            },
            max_attempts: Some(6),
            give_up_after: None,
        },
        reattach_grace: s(300),
        flap: FlapPolicy {
            window: s(60),
            max_transitions: 5,
            hold: s(20),
        },
        direct_rendezvous_budget: s(5),
        rendezvous_deadline: s(30),
        seal_deadline: s(30),
        probe_interval: None,
        settings_deadline: s(30),
        loser_redial_wait: s(2),
        rearm: Backoff {
            first_wait: s(5),
            factor: 2,
            max_wait: s(300),
        },
    }
}

#[cfg(not(target_family = "wasm"))]
mod native {
    use super::*;
    use citadel_proto::re_imports::{LoadedRoots, RootSource};

    /// One root this process generates, and nothing from the operating system. A node under test
    /// that never checks a server against the system's roots (every localhost and self-signed
    /// connection) is built on it, so starting it reads no OS trust store.
    pub struct LocalRoots;

    impl RootSource for LocalRoots {
        fn load(&self) -> LoadedRoots {
            static ROOT: std::sync::LazyLock<Vec<u8>> = std::sync::LazyLock::new(|| {
                citadel_wire::quic::generate_self_signed_cert()
                    .expect("a self-signed root")
                    .0
            });
            LoadedRoots {
                certs: vec![citadel_wire::exports::Certificate::from(ROOT.clone())],
                errors: vec![],
            }
        }
    }

    /// A node builder for tests: roots from [`LocalRoots`], not the operating system.
    pub fn node_builder() -> DefaultNodeBuilder {
        node_builder_for::<StackedRatchet>()
    }

    /// [`node_builder`] for any ratchet.
    pub fn node_builder_for<R: Ratchet>() -> NodeBuilder<R> {
        let mut builder = NodeBuilder::<R>::default();
        let _ = builder
            .with_root_source(&LocalRoots)
            .expect("the local roots are complete");
        builder
    }

    #[allow(dead_code)]
    pub fn server_test_node<'a, K: NetKernel<R> + 'a, R: Ratchet>(
        kernel: K,
        opts: impl FnOnce(&mut NodeBuilder<R>),
    ) -> (NodeFuture<'a, K>, SocketAddr) {
        server_test_node_inner(kernel, opts, false).0
    }

    /// Create a test server with an additional WebSocket listener.
    /// Returns `((NodeFuture, tcp_addr), ws_addr)`.
    #[allow(dead_code)]
    pub fn server_test_node_with_websocket<'a, K: NetKernel<R> + 'a, R: Ratchet>(
        kernel: K,
        opts: impl FnOnce(&mut NodeBuilder<R>),
    ) -> ((NodeFuture<'a, K>, SocketAddr), SocketAddr) {
        server_test_node_inner(kernel, opts, true)
    }

    fn server_test_node_inner<'a, K: NetKernel<R> + 'a, R: Ratchet>(
        kernel: K,
        opts: impl FnOnce(&mut NodeBuilder<R>),
        enable_websocket: bool,
    ) -> ((NodeFuture<'a, K>, SocketAddr), SocketAddr) {
        let mut builder = node_builder_for::<R>();
        let _ = builder.with_link_manager(LinkManagerMode::Legacy);
        // A `ServerMode::P2P` override rebinds this explicit port in TCP and UDP, so the port is
        // drawn by the server's own rule for a pair (a port drawn for TCP alone can sit in a range
        // reserved for UDP), and the UDP half is released for that rebind.
        let (tcp_listener, _udp) =
            citadel_proto::re_imports::server_socket_pair(SocketAddr::from(([127, 0, 0, 1], 0)))
                .expect("Failed to draw a loopback port free in both TCP and UDP");
        let bind_addr = tcp_listener.local_addr().unwrap();
        let builder = builder
            .with_node_type(NodeType::Server(bind_addr))
            .with_stun_servers(LOCALHOST_STUN_SERVERS)
            .with_direct_path(crate::prelude::DirectPathPolicy::CONSERVATIVE)
            .with_max_security_level(crate::test_common::localhost_max_security_level())
            .with_path_policy(localhost_path_policy())
            .with_server_limits(localhost_server_limits())
            .with_server_keep_alive(localhost_keep_alive())
            .with_group_mail_limits(localhost_group_mail_limits())
            .with_underlying_protocol(ServerMode::OrderedReliable(
                NativeOrderedReliableConfig::from_tokio_listener(tcp_listener).unwrap(),
            ));

        let ws_addr = if enable_websocket {
            let ws_listener = citadel_wire::socket_helpers::get_tcp_listener("127.0.0.1:0")
                .expect("Failed to create WebSocket TCP listener");
            let ws_addr = ws_listener.local_addr().unwrap();
            let _ = builder.with_bound_websocket_listener(ws_listener.into_std().unwrap());
            ws_addr
        } else {
            SocketAddr::from(([0, 0, 0, 0], 0))
        };

        (opts)(builder);

        ((builder.build::<K>(kernel).unwrap(), bind_addr), ws_addr)
    }

    #[allow(dead_code)]
    #[cfg(feature = "localhost-testing")]
    pub fn server_info<'a, R: Ratchet>() -> (NodeFuture<'a, EmptyKernel<R>>, SocketAddr) {
        server_test_node(EmptyKernel::<R>::default(), |_| {})
    }

    #[allow(dead_code)]
    #[cfg(not(feature = "localhost-testing"))]
    pub fn server_info<'a, R: Ratchet>() -> (NodeFuture<'a, EmptyKernel<R>>, SocketAddr) {
        panic!("Function server_info is not available without the localhost-testing feature");
    }

    #[allow(dead_code)]
    #[cfg(feature = "localhost-testing")]
    pub fn server_info_reactive<'a, F, Fut, R: Ratchet>(
        f: F,
        opts: impl FnOnce(&mut NodeBuilder<R>),
    ) -> (NodeFuture<'a, Box<dyn NetKernel<R> + 'a>>, SocketAddr)
    where
        F: Fn(CitadelClientServerConnection<R>) -> Fut + Send + Sync + 'a,
        Fut: Future<Output = Result<(), NetworkError>> + Send + Sync + 'a,
    {
        server_test_node(
            Box::new(ClientConnectListenerKernel::<_, _, R>::new(f)) as Box<dyn NetKernel<R>>,
            opts,
        )
    }

    #[allow(dead_code)]
    #[cfg(not(feature = "localhost-testing"))]
    pub fn server_info_reactive<
        'a,
        F: Fn(CitadelClientServerConnection<R>) -> Fut + Send + Sync + 'a,
        Fut: Future<Output = Result<(), NetworkError>> + Send + Sync + 'a,
        R: Ratchet,
    >(
        _f: F,
        _opts: impl FnOnce(&mut NodeBuilder<R>),
    ) -> (NodeFuture<'a, Box<dyn NetKernel<R> + 'a>>, SocketAddr) {
        panic!(
            "Function server_info_reactive is not available without the localhost-testing feature"
        );
    }
}

#[cfg(not(target_family = "wasm"))]
pub use native::*;

#[cfg(all(feature = "localhost-testing", not(target_family = "wasm")))]
#[path = "test_common_clock.rs"]
mod clock;
#[cfg(all(feature = "localhost-testing", not(target_family = "wasm")))]
pub use clock::{managed, server_on, ManualClock};

#[cfg(feature = "localhost-testing")]
pub async fn wait_for_peers() {
    let barrier = { TEST_BARRIER.lock().clone() };
    assert!(*DEADLOCK_INIT, "Deadlock detector not initialized");
    if let Some(test_barrier) = barrier {
        // Wait for all peers to reach this point in the code
        test_barrier.wait().await;
    }
}

#[cfg(not(feature = "localhost-testing"))]
pub async fn wait_for_peers() {}

#[cfg(feature = "localhost-testing")]
pub fn num_local_test_peers() -> usize {
    let barrier = { TEST_BARRIER.lock().clone() };
    assert!(*DEADLOCK_INIT, "Deadlock detector not initialized");
    if let Some(test_barrier) = barrier {
        // Wait for all peers to reach this point in the code
        test_barrier.count
    } else {
        panic!("Test barrier should be initialized")
    }
}

#[cfg(not(feature = "localhost-testing"))]
pub const fn num_local_test_peers() -> usize {
    0
}

#[cfg(feature = "localhost-testing")]
pub static TEST_BARRIER: citadel_io::Mutex<Option<TestBarrier>> = citadel_io::const_mutex(None);

#[derive(Clone)]
#[allow(dead_code)]
pub struct TestBarrier {
    #[allow(dead_code)]
    pub inner: std::sync::Arc<citadel_io::tokio::sync::Barrier>,
    count: usize,
}

#[cfg(feature = "localhost-testing")]
impl TestBarrier {
    pub fn setup(count: usize) {
        assert!(TEST_BARRIER.lock().replace(Self::new(count)).is_none(), "TestBarrier already set up. Make sure to run tests in separate program spaces to ensure that the barrier is not shared across tests. E.g., run with `cargo nextest run` instead of `cargo test`");
    }
    #[allow(dead_code)]
    pub(crate) fn new(count: usize) -> Self {
        Self {
            inner: std::sync::Arc::new(citadel_io::tokio::sync::Barrier::new(count)),
            count,
        }
    }
    pub async fn wait(&self) {
        let _ = self.inner.wait().await;
    }

    /// Unconditionally (re)installs the global test barrier. Unlike [`Self::setup`], which panics if
    /// a barrier is already present, this replaces any existing one. Intended for benches that run
    /// several peer-count configs back-to-back in a single process (each config needs a fresh barrier
    /// sized to that config's node count); not for the nextest-per-process test flow.
    pub fn reset(count: usize) {
        *TEST_BARRIER.lock() = Some(Self::new(count));
    }
}

#[cfg(not(feature = "localhost-testing"))]
impl TestBarrier {
    pub fn setup(_count: usize) {
        panic!("TestBarrier is not available without the localhost-testing feature");
    }
    #[allow(dead_code)]
    pub(crate) fn new(_count: usize) -> Self {
        panic!("TestBarrier is not available without the localhost-testing feature");
    }
    pub async fn wait(&self) {
        panic!("TestBarrier is not available without the localhost-testing feature");
    }
}

// `DEADLOCK_INIT` is always `true`; the background deadlock-detector thread only spawns when the
// opt-in `deadlock-detection` feature is on (it requires `citadel_io::deadlock`, which only exists
// then). This keeps `wait_for_peers`'s `assert!(*DEADLOCK_INIT)` valid in both configurations while
// letting benches run without the process-global lock tracker.
#[cfg(feature = "localhost-testing")]
lazy_static::lazy_static! {
    static ref DEADLOCK_INIT: bool = {
        #[cfg(feature = "deadlock-detection")]
        {
            let _ = std::thread::spawn(move || {
                log::trace!(target: "citadel", "Executing deadlock detector ...");
                use std::time::Duration;
                use citadel_io::deadlock;
                loop {
                    std::thread::sleep(Duration::from_secs(5));
                    let deadlocks = deadlock::check_deadlock();
                    if deadlocks.is_empty() {
                        log::trace!(target: "citadel", "No deadlocks detected");
                        continue;
                    }

                    log::error!(target: "citadel", "{} deadlocks detected", deadlocks.len());
                    for (i, threads) in deadlocks.iter().enumerate() {
                        log::error!(target: "citadel", "Deadlock #{}", i);
                        for t in threads {
                            log::error!(target: "citadel", "Thread Id {:#?}", t.thread_id());
                            log::error!(target: "citadel", "{:#?}", t.backtrace());
                        }
                    }
                }
            });
        }

        true
    };
}

/// Releases a split UDP channel without racing the peer: both sides rendezvous on the test
/// barrier first, so the `DisconnectUDP` fired by dropping the receive half only ever tears down
/// an idle subsystem. Use this instead of `std::mem::forget` in barrier-synchronised tests.
#[cfg(feature = "localhost-testing")]
pub async fn finish_udp_channel<R: Ratchet>(
    tx: citadel_proto::prelude::OutboundUdpSender,
    rx: citadel_proto::prelude::PeerChannelRecvHalf<R>,
) {
    wait_for_peers().await;
    drop((tx, rx));
}

#[cfg_attr(
    feature = "localhost-testing",
    tracing::instrument(level = "trace", target = "citadel")
)]
#[allow(dead_code, clippy::cognitive_complexity)]
pub async fn udp_mode_assertions<R: Ratchet>(
    udp_mode: UdpMode,
    udp_channel_rx_opt: Option<citadel_io::tokio::sync::oneshot::Receiver<UdpChannel<R>>>,
) {
    use futures::StreamExt;
    citadel_logging::info!(target: "citadel", "Inside UDP mode assertions ...");
    match udp_mode {
        UdpMode::Enabled => {
            citadel_logging::info!(target: "citadel", "Inside UDP mode assertions AB1 ...");
            assert!(udp_channel_rx_opt.is_some());
            citadel_logging::info!(target: "citadel", "Inside UDP mode assertions AB1.5 ...");
            let chan = udp_channel_rx_opt.unwrap().await.unwrap();
            citadel_logging::info!(target: "citadel", "Inside UDP mode assertions AB2 ...");
            let (tx, mut rx) = chan.split();

            // UDP does not promise delivery, and this used to assert that it
            // does: two datagrams sent, two receives awaited, both unbounded.
            // One dropped datagram blocked `rx.next()` for the rest of the test
            // and died at the 180s timeout with no indication of where.
            //
            // Every connected PAIR runs this, so the exposure scales with the
            // peer count — which is exactly the observed pattern:
            // `test_peer_to_peer_file_transfer::case_2` (3 peers, 3 pairs)
            // timed out where `case_1` (2 peers, 1 pair) passed in seconds.
            //
            // Resending until the echo arrives tests what was meant — that the
            // channel carries datagrams — without asserting a guarantee UDP has
            // never made. The bound turns a silent 180s hang into a failure that
            // says what did not happen.
            const RESEND_EVERY: Duration = Duration::from_millis(200);
            const RESENDS_BEFORE_GIVING_UP: usize = 150; // 30s
            for exchange in ["first", "second"] {
                let mut delivered = false;
                for _ in 0..RESENDS_BEFORE_GIVING_UP {
                    tx.unbounded_send(b"Hello, world!" as &[u8]).unwrap();
                    match citadel_io::time::timeout(RESEND_EVERY, rx.next()).await {
                        Ok(Some(message)) => {
                            assert_eq!(message.as_ref(), b"Hello, world!");
                            delivered = true;
                            break;
                        }
                        Ok(None) => panic!("the UDP channel closed during the {exchange} exchange"),
                        Err(_) => continue, // dropped; send it again
                    }
                }
                assert!(
                    delivered,
                    "no UDP datagram came back in 30s during the {exchange} exchange",
                );
                if exchange == "first" {
                    citadel_logging::info!(target: "citadel", "Inside UDP mode assertions AB2.5 ...");
                }
            }
            // Keep SENDING while waiting, not just waiting.
            //
            // The exchange is mutual: each side sends and each side expects to
            // receive. A peer that completes first used to stop sending and
            // sleep, which strands a peer whose datagram was lost — it resends
            // into somebody who will never answer. That is why resend-only
            // recovered the 2-peer case and not the 3-peer one, where a peer
            // holds two connections and finishes one before the other.
            for _ in 0..15 {
                let _ = tx.unbounded_send(b"Hello, world!" as &[u8]);
                citadel_io::time::sleep(Duration::from_millis(200)).await;
            }
            //wait_for_peers().await;
            std::mem::forget((tx, rx)); // do not run destructor to not trigger premature
        }

        UdpMode::Disabled => {
            citadel_logging::info!(target: "citadel", "Inside UDP mode assertions AB0-null ...");
            assert!(udp_channel_rx_opt.is_none());
        }
    }

    log::info!(target: "citadel", "Done w/ UDP mode assertions");
}

#[cfg(feature = "localhost-testing")]
#[allow(dead_code)]
pub async fn p2p_assertions<R: Ratchet>(session_cid: u64, conn_success: &PeerConnectSuccess<R>) {
    log::info!(target: "citadel", "Inside p2p assertions ...");
    let peer_cid = conn_success.channel.get_peer_cid();

    assert_eq!(session_cid, conn_success.channel.get_session_cid());
    assert_ne!(session_cid, peer_cid);
    assert!(conn_success
        .remote
        .inner
        .account_manager()
        .get_persistence_handler()
        .hyperlan_peer_exists(session_cid, peer_cid)
        .await
        .unwrap());

    log::info!(target: "citadel", "Done w/ p2p mode assertions");
}

#[cfg(not(feature = "localhost-testing"))]
#[allow(dead_code)]
pub async fn p2p_assertions<R: Ratchet>(_session_cid: u64, _conn_success: &PeerConnectSuccess<R>) {}
