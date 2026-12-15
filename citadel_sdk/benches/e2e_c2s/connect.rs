//! B3: cold connect time. Each round builds a fresh client node and times from the start of the
//! build to the connection callback (node start, TCP/TLS, the PQ handshake and the session's
//! first ratchet), then shuts that client down. One server serves every round.

use crate::history::{percentiles, Percentiles};
use crate::session::{client_node, security, server_opts};
use citadel_io::tokio;
use citadel_sdk::prefabs::client::single_connection::SingleClientServerConnectionKernel;
use citadel_sdk::prefabs::client::DefaultServerConnectionSettingsBuilder;
use citadel_sdk::prelude::*;
use citadel_sdk::test_common::server_info_reactive;
use citadel_types::crypto::{EncryptionAlgorithm, SecrecyMode};
use std::sync::Arc;
use std::time::{Duration, Instant};
use uuid::Uuid;

pub async fn run(rounds: usize) -> Percentiles {
    let (server, server_addr) = server_info_reactive::<_, _, StackedRatchet>(
        |_connection| async move { Ok(()) },
        server_opts,
    );
    let server = tokio::task::spawn(server);
    let mut samples: Vec<Duration> = Vec::with_capacity(rounds);
    for round in 0..rounds {
        let slot = Arc::new(citadel_io::Mutex::new(None));
        let slot_c = slot.clone();
        let t0 = Instant::now();
        let settings = DefaultServerConnectionSettingsBuilder::transient_with_id(
            server_addr,
            Uuid::new_v4(),
            CertVerification::SelfSignedAccepted,
        )
        .with_udp_mode(UdpMode::Disabled)
        .with_session_security_settings(security(
            EncryptionAlgorithm::AES_GCM_256,
            SecrecyMode::BestEffort,
        ))
        .build()
        .unwrap();
        let kernel = SingleClientServerConnectionKernel::new(settings, move |connection| {
            *slot_c.lock() = Some(t0.elapsed());
            async move {
                let _ = connection.shutdown_kernel().await;
                Ok(())
            }
        });
        let _ = client_node().build(kernel).unwrap().await;
        let elapsed = slot.lock().take();
        samples.push(elapsed.unwrap_or_else(|| panic!("connect round {round} never connected")));
    }
    server.abort();
    percentiles(&mut samples, 1e3)
}
