//! One client-server session per case: a pipelined throughput phase, a serial ping-pong latency
//! phase, then serial C2S rekeys, all on the same connection (B2 and B4).

use crate::history::{percentiles, Percentiles};
use citadel_io::tokio;
use citadel_sdk::prefabs::client::single_connection::SingleClientServerConnectionKernel;
use citadel_sdk::prefabs::client::DefaultServerConnectionSettingsBuilder;
use citadel_sdk::prelude::*;
use citadel_sdk::test_common::server_info_reactive;
use citadel_types::crypto::{EncryptionAlgorithm, KemAlgorithm, SecrecyMode};
use futures::StreamExt;
use std::sync::Arc;
use std::time::{Duration, Instant};
use uuid::Uuid;

const IN_FLIGHT_BYTES: usize = 32 * 1024 * 1024;

pub struct Case {
    pub name: &'static str,
    pub enc: EncryptionAlgorithm,
    pub secrecy: SecrecyMode,
    pub payload: usize,
}

pub struct Counts {
    pub msgs: usize,
    pub lat_rounds: usize,
    pub rekeys: usize,
}

pub struct Outcome {
    pub msgs_per_sec: f64,
    pub rtt_us: Percentiles,
    /// `None` when the case runs no rekeys.
    pub rekey_us: Option<Percentiles>,
}

type Slot = Arc<citadel_io::Mutex<Option<Outcome>>>;

fn payload(len: usize, idx: u64) -> SecBuffer {
    let mut v = vec![0u8; len];
    v[..8].copy_from_slice(&idx.to_be_bytes());
    v.into()
}

/// Echoes exactly `total` messages; a count, not channel close, ends it (a peer's close does not
/// reliably surface as the end of the stream).
async fn echo_server<R: Ratchet>(
    mut connection: CitadelClientServerConnection<R>,
    total: usize,
    barrier: Arc<tokio::sync::Barrier>,
) -> Result<(), NetworkError> {
    let (mut tx, mut rx) = connection.take_channel().unwrap().split();
    for _ in 0..total {
        match rx.next().await {
            Some(msg) => {
                if tx.send(msg).await.is_err() {
                    break;
                }
            }
            None => break,
        }
    }
    barrier.wait().await;
    let _ = connection.shutdown_kernel().await;
    Ok(())
}

/// One rekey to completion. `rekey` answers `None` when another is already running (a BestEffort
/// session starts its own as messages flow): that call is retried and its wait not counted.
async fn timed_rekey<R: Ratchet>(
    connection: &CitadelClientServerConnection<R>,
) -> Result<Duration, NetworkError> {
    loop {
        let t = Instant::now();
        if connection.rekey().await?.is_some() {
            return Ok(t.elapsed());
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

async fn exchange<R: Ratchet>(
    connection: &mut CitadelClientServerConnection<R>,
    len: usize,
    counts: &Counts,
) -> Result<Outcome, NetworkError> {
    let (mut tx, mut rx) = connection.take_channel().unwrap().split();
    // Pipelined, with at most IN_FLIGHT_BYTES unanswered: the protocol ends a stream whose queue
    // passes 256 MiB (outbound_budget), which 20,000 unbounded 64 KiB sends would.
    let window = Arc::new(tokio::sync::Semaphore::new((IN_FLIGHT_BYTES / len).max(1)));
    let t0 = Instant::now();
    let sender = async {
        for idx in 0..counts.msgs {
            window
                .acquire()
                .await
                .expect("the window stays open")
                .forget();
            tx.send(payload(len, idx as u64)).await?;
        }
        Ok::<_, NetworkError>(tx)
    };
    let receiver = async {
        for _ in 0..counts.msgs {
            let _ = rx
                .next()
                .await
                .ok_or_else(|| NetworkError::msg("closed mid-throughput".to_string()))?;
            window.add_permits(1);
        }
        Ok::<_, NetworkError>(rx)
    };
    let (tx_res, rx_res) = futures::future::join(sender, receiver).await;
    let (mut tx, mut rx) = (tx_res?, rx_res?);
    let msgs_per_sec = counts.msgs as f64 / t0.elapsed().as_secs_f64();

    let mut rtts = Vec::with_capacity(counts.lat_rounds);
    for idx in 0..counts.lat_rounds {
        let t = Instant::now();
        tx.send(payload(len, idx as u64)).await?;
        let _ = rx
            .next()
            .await
            .ok_or_else(|| NetworkError::msg("closed mid-latency".to_string()))?;
        rtts.push(t.elapsed());
    }

    let mut rekeys: Vec<Duration> = Vec::with_capacity(counts.rekeys);
    if counts.rekeys > 0 {
        // Settles any rekey the message phases left running; not counted.
        let _ = timed_rekey(connection).await?;
    }
    for _ in 0..counts.rekeys {
        rekeys.push(timed_rekey(connection).await?);
    }
    Ok(Outcome {
        msgs_per_sec,
        rtt_us: percentiles(&mut rtts, 1e6),
        rekey_us: (!rekeys.is_empty()).then(|| percentiles(&mut rekeys, 1e6)),
    })
}

async fn client_drive<R: Ratchet>(
    mut connection: CitadelClientServerConnection<R>,
    len: usize,
    counts: &Counts,
    barrier: Arc<tokio::sync::Barrier>,
    out: Slot,
) -> Result<(), NetworkError> {
    let result = exchange(&mut connection, len, counts).await;
    // The server waits at the barrier whatever happened here; a failed exchange leaves the slot
    // empty, which `run` makes fatal, instead of hanging both sides.
    let failed = result.as_ref().err().map(|e| e.to_string());
    if let Ok(outcome) = result {
        *out.lock() = Some(outcome);
    }
    barrier.wait().await;
    let _ = connection.shutdown_kernel().await;
    match failed {
        Some(e) => Err(NetworkError::msg(e)),
        None => Ok(()),
    }
}

/// Three loopback STUN responders for every node of the bench, so NAT identification answers
/// at once, as it does against a nearby STUN server, instead of waiting out its 3 s timeout.
pub fn stun_servers() -> Vec<String> {
    static SERVERS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    SERVERS
        .get_or_init(|| {
            (0..3)
                .map(|_| {
                    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("a loopback port");
                    socket.set_nonblocking(true).expect("a non-blocking socket");
                    let addr = socket.local_addr().unwrap().to_string();
                    // Detached on the bench's one runtime, which outlives every case.
                    drop(tokio::spawn(async move {
                        let socket = tokio::net::UdpSocket::from_std(socket).unwrap();
                        citadel_sdk::test_common::answer_stun(socket).await
                    }));
                    addr
                })
                .collect()
        })
        .clone()
}

/// The client node every case builds: loopback, no UDP, the test levels.
pub fn client_node() -> DefaultNodeBuilder {
    let mut builder = DefaultNodeBuilder::default();
    let _ = builder
        .with_link_manager(LinkManagerMode::Legacy)
        .with_stun_servers(stun_servers())
        .with_direct_path(DirectPathPolicy::CONSERVATIVE)
        .with_max_security_level(citadel_sdk::test_common::localhost_max_security_level());
    builder
}

/// The server's options: the bench's STUN responders in place of the unanswered test ones.
pub fn server_opts(builder: &mut NodeBuilder<StackedRatchet>) {
    let _ = builder.with_stun_servers(stun_servers());
}

pub fn security(enc: EncryptionAlgorithm, secrecy: SecrecyMode) -> SessionSecuritySettings {
    SessionSecuritySettingsBuilder::default()
        .with_secrecy_mode(secrecy)
        .with_crypto_params(KemAlgorithm::MlKem768Fips203 + enc)
        .build()
        .unwrap()
}

pub async fn run(case: &Case, counts: Counts) -> Outcome {
    let total = counts.msgs + counts.lat_rounds;
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let server_barrier = barrier.clone();
    let (server, server_addr) = server_info_reactive::<_, _, StackedRatchet>(
        move |connection| echo_server(connection, total, server_barrier.clone()),
        server_opts,
    );
    let result: Slot = Arc::new(citadel_io::Mutex::new(None));
    let result_c = result.clone();
    let settings = DefaultServerConnectionSettingsBuilder::transient_with_id(
        server_addr,
        Uuid::new_v4(),
        CertVerification::SelfSignedAccepted,
    )
    .with_udp_mode(UdpMode::Disabled)
    .with_session_security_settings(security(case.enc, case.secrecy))
    .build()
    .unwrap();
    let len = case.payload;
    let counts = Arc::new(counts);
    let kernel = SingleClientServerConnectionKernel::new(settings, move |connection| {
        let counts = counts.clone();
        let (barrier, out) = (barrier.clone(), result_c.clone());
        async move { client_drive(connection, len, &counts, barrier, out).await }
    });
    let server = tokio::task::spawn(server);
    let client = tokio::task::spawn(client_node().build(kernel).unwrap());
    let (s, c) = futures::future::join(server, client).await;
    // A task panic surfaces here; a node's Err at shutdown is the benign teardown signal, and a
    // failed exchange leaves the slot empty, which the expect below makes fatal.
    let _ = s.expect("server task panicked");
    let _ = c.expect("client task panicked");
    let outcome = result.lock().take();
    outcome.unwrap_or_else(|| panic!("{}: the client produced no outcome", case.name))
}
