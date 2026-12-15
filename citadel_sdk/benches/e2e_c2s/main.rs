//! The end-to-end regression benches, built as the SDK ships (B2 messaging, B3 connect, B4 rekey).
//!
//! Built with `bench-harness`, never `localhost-testing`: that feature compiles tracing spans into
//! every packet processor and test hooks into the send path, so a bench built with it measures
//! code no product runs. A build with it refuses to run.
//!
//! Run: `BENCH_RUNNER=<machine> cargo bench -p citadel_sdk --features bench-harness --bench e2e_c2s`
//! Env (each optional, each a sample count): `BENCH_MSGS` (throughput messages per case, 20000),
//! `BENCH_LAT_ROUNDS` (ping-pongs per case, 2000), `BENCH_REKEYS` (200), `BENCH_CONNECTS` (100).
//! The defaults are sized for a stable p99 in a few minutes; p999 needs `BENCH_LAT_ROUNDS` >= 1000.

#[cfg(all(feature = "mimalloc", not(target_family = "wasm")))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(all(
    feature = "bench-harness",
    feature = "multi-threaded",
    not(target_family = "wasm")
))]
mod connect;
#[cfg(all(
    feature = "bench-harness",
    feature = "multi-threaded",
    not(target_family = "wasm")
))]
#[path = "../common/history.rs"]
mod history;
#[cfg(all(
    feature = "bench-harness",
    feature = "multi-threaded",
    not(target_family = "wasm")
))]
mod session;

#[cfg(all(
    feature = "bench-harness",
    feature = "multi-threaded",
    not(target_family = "wasm")
))]
fn run() {
    use citadel_io::tokio;
    use citadel_types::crypto::{EncryptionAlgorithm as E, SecrecyMode as S};
    use history::{record, Entry};
    use session::{Case, Counts};

    let count = |key: &str, default: usize| -> usize {
        std::env::var(key).map_or(default, |v| {
            v.parse()
                .unwrap_or_else(|_| panic!("{key}={v} is not a count"))
        })
    };
    let (msgs, lat_rounds) = (
        count("BENCH_MSGS", 20_000),
        count("BENCH_LAT_ROUNDS", 2_000),
    );
    let (rekeys, connects) = (count("BENCH_REKEYS", 200), count("BENCH_CONNECTS", 100));
    let cases = [
        Case {
            name: "aes_gcm_256/best_effort/64B",
            enc: E::AES_GCM_256,
            secrecy: S::BestEffort,
            payload: 64,
        },
        Case {
            name: "aes_gcm_256/best_effort/4KiB",
            enc: E::AES_GCM_256,
            secrecy: S::BestEffort,
            payload: 4096,
        },
        Case {
            name: "aes_gcm_256/best_effort/64KiB",
            enc: E::AES_GCM_256,
            secrecy: S::BestEffort,
            payload: 65536,
        },
        Case {
            name: "chacha20_poly1305/best_effort/4KiB",
            enc: E::ChaCha20Poly_1305,
            secrecy: S::BestEffort,
            payload: 4096,
        },
        Case {
            name: "aes_gcm_256/perfect/4KiB",
            enc: E::AES_GCM_256,
            secrecy: S::Perfect,
            payload: 4096,
        },
    ];
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    for (i, case) in cases.iter().enumerate() {
        // Rekeys run once, on the first case's connection: their cost does not depend on payload.
        let counts = Counts {
            msgs,
            lat_rounds,
            rekeys: if i == 0 { rekeys } else { 0 },
        };
        let out = rt.block_on(session::run(case, counts));
        record(&Entry {
            suite: "b2_throughput",
            case: case.name,
            p50: out.msgs_per_sec,
            p99: out.msgs_per_sec,
            p999: None,
            unit: "msgs/s",
        });
        let r = &out.rtt_us;
        record(&Entry {
            suite: "b2_rtt",
            case: case.name,
            p50: r.p50,
            p99: r.p99,
            p999: Some(r.p999),
            unit: "us",
        });
        if let Some(k) = out.rekey_us {
            record(&Entry {
                suite: "b4_rekey",
                case: "c2s/aes_gcm_256",
                p50: k.p50,
                p99: k.p99,
                p999: None,
                unit: "us",
            });
        }
    }
    let c = rt.block_on(connect::run(connects));
    record(&Entry {
        suite: "b3_connect",
        case: "c2s/tcp_tls/cold",
        p50: c.p50,
        p99: c.p99,
        p999: None,
        unit: "ms",
    });
}

fn main() {
    if cfg!(feature = "localhost-testing") {
        eprintln!("e2e_c2s refuses a localhost-testing build: it would measure the instrumented protocol. Use --features bench-harness only.");
        std::process::exit(2);
    }
    #[cfg(all(
        feature = "bench-harness",
        feature = "multi-threaded",
        not(target_family = "wasm")
    ))]
    run();
    #[cfg(not(all(
        feature = "bench-harness",
        feature = "multi-threaded",
        not(target_family = "wasm")
    )))]
    eprintln!("e2e_c2s needs --features bench-harness on a multi-threaded native build; skipping");
}
