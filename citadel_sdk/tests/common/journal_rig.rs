//! For the C2S journal tests: an echo server behind a [`KillableProxy`], and a managed client
//! whose heal steps the test sees. The proxy reads the client's link frame by frame from the start
//! ([`NO_FRAME`]), so a test can make the link die at a chosen frame later.

use super::heal_steps::Observed;
use super::link_kill::KillableProxy;
use citadel_io::tokio;
use citadel_io::tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver};
use citadel_sdk::prefabs::client::single_connection::SingleClientServerConnectionKernel;
use citadel_sdk::prefabs::client::ServerConnectionSettingsBuilder;
use citadel_sdk::prelude::*;
use citadel_sdk::test_common::{managed, server_info_reactive, ManualClock};
use futures::StreamExt;
use std::future::Future;
use std::time::Duration;
use uuid::Uuid;

/// A header no frame has (the disabled obfuscator's key packet is all `0xFF`).
pub const NO_FRAME: (u8, u8) = (0xEE, 0xEE);
/// The header of a message or a rekey frame: `GROUP_PACKET`, `GROUP_HEADER`.
pub const GROUP_HEADER: (u8, u8) = (2, 0);
/// Bounds each wait on a loaded runner. Without the journal the awaited frame never arrives, at
/// any speed: the bound only turns that into a failure instead of a hang.
pub const PATIENCE: Duration = Duration::from_secs(60);

/// What the client's handler is given besides its connection.
pub struct Rig {
    pub proxy: KillableProxy,
    pub steps: UnboundedReceiver<LinkHealEvent>,
    /// The client's link clock: a heal attempt after a failed one waits for it.
    pub clock: std::sync::Arc<ManualClock>,
    pub username: String,
}

/// Runs `body` as a managed client under `policy`, against an echo server, through the proxy.
pub async fn run<F, Fut>(policy: LinkPolicy, body: F)
where
    F: FnOnce(CitadelClientServerConnection<StackedRatchet>, Rig) -> Fut + Send + 'static,
    Fut: Future<Output = Result<(), NetworkError>> + Send + 'static,
{
    citadel_logging::setup_log();
    let (server, server_addr) = server_info_reactive::<_, _, StackedRatchet>(
        |mut connection| async move {
            let (mut tx, mut rx) = connection.take_channel().unwrap().split();
            while let Some(msg) = rx.next().await {
                tx.send(msg).await?;
            }
            Ok(())
        },
        |builder| {
            let _ = builder.with_link_manager(managed(ManualClock::new()));
        },
    );
    let proxy = KillableProxy::start(server_addr).await;
    proxy.withhold.arm(NO_FRAME.0, NO_FRAME.1);
    let username = format!("jr_{}", &Uuid::new_v4().to_string()[..8]);
    let clock = ManualClock::new();
    let (steps_tx, steps) = unbounded_channel();
    let rig = Rig {
        proxy: proxy.clone(),
        steps,
        clock: clock.clone(),
        username: username.clone(),
    };
    let inner = SingleClientServerConnectionKernel::new(
        ServerConnectionSettingsBuilder::<StackedRatchet, _>::credentialed_registration(
            proxy.addr,
            username.as_str(),
            username.as_str(),
            "password123",
            CertVerification::SelfSignedAccepted,
        )
        .with_udp_mode(UdpMode::Disabled)
        .build()
        .unwrap(),
        move |conn| body(conn, rig),
    );
    let client = citadel_sdk::test_common::node_builder()
        .with_direct_path(citadel_sdk::prelude::DirectPathPolicy::CONSERVATIVE)
        .with_link_manager(LinkManagerMode::Managed(
            ManagedLinks::new(clock, policy).unwrap(),
        ))
        .with_stun_servers(citadel_sdk::test_common::LOCALHOST_STUN_SERVERS)
        .with_max_security_level(citadel_sdk::test_common::localhost_max_security_level())
        .build(Observed {
            inner,
            steps: steps_tx,
        })
        .unwrap();
    let task = async move {
        tokio::select! {
            res = server => panic!("the server ended first: {:?}", res.map(|_| ())),
            res = client => res.map(|_| ()),
        }
    };
    let result = citadel_io::time::runnable_timeout(PATIENCE * 5, task)
        .await
        .expect("the test timed out");
    assert!(result.is_ok(), "{result:?}");
}

/// The next heal step, within [`PATIENCE`].
pub async fn next_step(steps: &mut UnboundedReceiver<LinkHealEvent>) -> HealStep {
    tokio::time::timeout(PATIENCE, steps.recv())
        .await
        .expect("no heal step")
        .expect("the kernel is gone")
        .step
}
