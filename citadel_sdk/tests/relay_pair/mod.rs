//! Two peers behind a localhost test server, and the helpers their path tests share.
#![allow(dead_code)]

#[cfg(all(test, feature = "localhost-testing", unix))]
mod kill;

#[cfg(all(test, feature = "localhost-testing"))]
pub mod pair {
    #[cfg(unix)]
    pub use super::kill::{kill_udp_socket, kill_udp_sockets_at};
    use citadel_io::tokio;
    use citadel_sdk::prefabs::client::peer_connection::PeerConnectionKernel;
    use citadel_sdk::prefabs::client::DefaultServerConnectionSettingsBuilder;
    use citadel_sdk::prelude::*;
    use citadel_sdk::remote_ext::results::PeerConnectSuccess;
    use citadel_sdk::test_common::{server_info, wait_for_peers, TestBarrier};
    use futures::future::BoxFuture;
    use futures::stream::FuturesUnordered;
    use futures::{StreamExt, TryStreamExt};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use uuid::Uuid;

    pub type Peer = Arc<
        dyn Fn(usize, PeerConnectSuccess<StackedRatchet>) -> BoxFuture<'static, ()> + Send + Sync,
    >;

    /// Sees each path outcome a peer's kernel is sent, with the peer's index.
    pub type PathObserver = Arc<dyn Fn(usize, PeerPathOutcome) + Send + Sync>;

    /// Runs two peers behind a test server; `peer` gets each side's connection as it arrives.
    pub async fn run_pair(turn: Option<TurnRelayConfig>, udp_mode: UdpMode, peer: Peer) {
        let server = server_info::<StackedRatchet>();
        run_pair_on(server, turn, udp_mode, peer, Arc::new(|_, _| {})).await
    }

    /// [`run_pair`] behind the given test server, with every `NodeResult::PeerPathOutcome`
    /// either kernel receives shown to `observe` before the kernel handles it.
    pub async fn run_pair_on<K: NetKernel<StackedRatchet>>(
        server: (NodeFuture<'static, K>, std::net::SocketAddr),
        turn: Option<TurnRelayConfig>,
        udp_mode: UdpMode,
        peer: Peer,
        observe: PathObserver,
    ) {
        let mode = citadel_sdk::test_common::link_mode;
        run_pair_with(server, turn, udp_mode, peer, observe, mode).await
    }

    /// [`run_pair_on`] with each peer built on the link mode `mode` returns.
    pub async fn run_pair_with<K: NetKernel<StackedRatchet>>(
        server: (NodeFuture<'static, K>, std::net::SocketAddr),
        turn: Option<TurnRelayConfig>,
        udp_mode: UdpMode,
        peer: Peer,
        observe: PathObserver,
        mode: impl Fn() -> LinkManagerMode,
    ) {
        let configure = |_, builder: &mut DefaultNodeBuilder| {
            let _ = builder.with_link_manager(mode());
        };
        run_pair_built(server, turn, udp_mode, peer, observe, configure).await
    }

    /// [`run_pair_on`] with each peer's node finished by `configure`, given the peer's index.
    /// It names the link mode, which has no default.
    pub async fn run_pair_built<K: NetKernel<StackedRatchet>>(
        (server, server_addr): (NodeFuture<'static, K>, std::net::SocketAddr),
        turn: Option<TurnRelayConfig>,
        udp_mode: UdpMode,
        peer: Peer,
        observe: PathObserver,
        configure: impl Fn(usize, &mut DefaultNodeBuilder),
    ) {
        citadel_logging::setup_log();
        TestBarrier::setup(2);
        let finished = Arc::new(AtomicUsize::new(0));
        let uuids = [Uuid::new_v4(), Uuid::new_v4()];
        let kernels = FuturesUnordered::new();
        for me in 0..2 {
            let mut setup = PeerConnectionSetupAggregator::default()
                .with_peer_custom(uuids[1 - me])
                .ensure_registered()
                .with_udp_mode(udp_mode);
            if let Some(turn) = turn.clone() {
                setup = setup.with_turn_config(turn);
            }
            let settings = DefaultServerConnectionSettingsBuilder::transient_with_id(
                server_addr,
                uuids[me],
                CertVerification::SelfSignedAccepted,
            )
            .build()
            .unwrap();
            let peer = peer.clone();
            let finished = finished.clone();
            let inner = PeerConnectionKernel::new(
                settings,
                setup.add(),
                move |mut results, remote| async move {
                    let conn = results.recv().await.unwrap().unwrap();
                    peer(me, conn).await;
                    finished.fetch_add(1, Ordering::SeqCst);
                    wait_for_peers().await;
                    remote.shutdown_kernel().await
                },
            );
            let kernel = Observed {
                inner,
                me,
                observe: observe.clone(),
            };
            let mut builder = citadel_sdk::test_common::node_builder();
            builder
                .with_stun_servers(citadel_sdk::test_common::LOCALHOST_STUN_SERVERS)
                .with_direct_path(citadel_sdk::prelude::DirectPathPolicy::CONSERVATIVE)
                .with_max_security_level(citadel_sdk::test_common::localhost_max_security_level());
            configure(me, &mut builder);
            let client = builder.build(kernel).unwrap();
            kernels.push(async move { client.await.map(|_| ()) });
        }
        let clients = Box::pin(async move { kernels.try_collect::<()>().await.map(|_| ()) });
        // A hang guard for the whole pair, not a latency assertion.
        let result = tokio::time::timeout(
            Duration::from_secs(150),
            futures::future::try_select(server, clients),
        )
        .await;
        assert!(result.expect("test timed out").is_ok());
        assert_eq!(finished.load(Ordering::SeqCst), 2);
    }

    /// A kernel that shows its path outcomes to an observer and hands everything to `inner`.
    struct Observed<K> {
        inner: K,
        me: usize,
        observe: PathObserver,
    }

    #[async_trait]
    impl<K: NetKernel<StackedRatchet>> NetKernel<StackedRatchet> for Observed<K> {
        fn load_remote(&mut self, remote: NodeRemote<StackedRatchet>) -> Result<(), NetworkError> {
            self.inner.load_remote(remote)
        }

        async fn on_start(&self) -> Result<(), NetworkError> {
            self.inner.on_start().await
        }

        async fn on_node_event_received(
            &self,
            message: NodeResult<StackedRatchet>,
        ) -> Result<(), NetworkError> {
            if let NodeResult::PeerPathOutcome(outcome) = &message {
                (self.observe)(self.me, outcome.clone());
            }
            self.inner.on_node_event_received(message).await
        }

        async fn on_stop(&mut self) -> Result<(), NetworkError> {
            self.inner.on_stop().await
        }
    }

    pub fn data(seq: u32) -> Vec<u8> {
        let mut out = vec![0u8];
        out.extend_from_slice(&seq.to_be_bytes());
        out
    }

    pub fn end(total: u32) -> Vec<u8> {
        let mut out = vec![1u8];
        out.extend_from_slice(&total.to_be_bytes());
        out
    }

    /// Reads a stream written with [`data`]/[`end`]: every sequence number exactly once, in order.
    pub async fn receive_in_order(rx: &mut PeerChannelRecvHalf<StackedRatchet>, who: usize) -> u32 {
        let mut next = 0u32;
        loop {
            let msg = rx.next().await.expect("channel closed mid-stream");
            let bytes = msg.as_ref();
            let n = u32::from_be_bytes(bytes[1..5].try_into().unwrap());
            match bytes[0] {
                0 => {
                    assert_eq!(n, next, "peer {who}: message out of order or duplicated");
                    next += 1;
                }
                _ => {
                    assert_eq!(
                        n, next,
                        "peer {who}: messages missing before the end marker"
                    );
                    return next;
                }
            }
        }
    }

    /// A TURN relay that silently drops every packet: the direct attempt is skipped (relay-only)
    /// and the relay attempt runs until it gives up, so the campaign is still running when the
    /// application gets its channel and then fails.
    pub fn black_hole_relay() -> TurnRelayConfig {
        TurnRelayConfig::new(
            vec![TurnServerCredential::new(
                "turn:192.0.2.1:3478?transport=udp",
                "user",
                "pass",
                None,
            )
            .unwrap()],
            TurnPolicy::RelayOnly,
        )
    }
}
