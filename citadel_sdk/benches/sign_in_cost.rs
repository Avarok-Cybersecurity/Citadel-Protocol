//! B5: the client's sign-in hash, Argon2id at the cost the SDK ships, timed as a node runs it
//! (`AsyncArgon` on the blocking pool, lanes in parallel natively).
//!
//! It is also the cost-floor guard. The bench fails, and so does its CI job, when:
//! - the shipped parameters fall below the ones pinned here (64 MiB, 10 passes, 8 lanes, 32-byte
//!   hash), which is how a "speed-up" that weakens every new account's password hash would look;
//! - one hash finishes under `MIN_PLAUSIBLE_HASH`, which a hash at that cost cannot (it reads and
//!   writes 640 MiB), so the parameters were not applied.
//!
//! `ci/bench_compare.py` adds the third guard: a p50 that drops by half against the same runner's
//! history fails, where every other suite fails only on a rise.
//!
//! Run: `BENCH_RUNNER=<machine> cargo bench -p citadel_sdk --bench sign_in_cost`
//! (`BENCH_HASHES`, the sample count, is optional: 20.)

#[cfg(not(target_family = "wasm"))]
#[path = "common/history.rs"]
mod history;

#[cfg(not(target_family = "wasm"))]
fn run() {
    use citadel_crypt::argon::argon_container::{
        ArgonDefaultServerSettings, ArgonSettings, ArgonStatus, AsyncArgon,
    };
    use citadel_io::tokio;
    use citadel_types::crypto::SecBuffer;
    use history::{percentiles, record, Entry};
    use std::time::{Duration, Instant};

    // The parameters the SDK ships today. Lowering any of them must be a reviewed decision that
    // edits this line too, never a side effect.
    const PINNED_MEM_KIB: u32 = 64 * 1024;
    const PINNED_PASSES: u32 = 10;
    const PINNED_LANES: u32 = 8;
    const PINNED_HASH_LEN: u32 = 32;
    const MIN_PLAUSIBLE_HASH: Duration = Duration::from_millis(20);

    let shipped = ArgonDefaultServerSettings::default();
    let floor_held = shipped.mem_cost >= PINNED_MEM_KIB
        && shipped.time_cost >= PINNED_PASSES
        && shipped.lanes >= PINNED_LANES
        && shipped.hash_length >= PINNED_HASH_LEN;
    assert!(
        floor_held,
        "the shipped Argon2 cost fell below the pinned floor: {} KiB, {} passes, {} lanes, {}-byte hash",
        shipped.mem_cost, shipped.time_cost, shipped.lanes, shipped.hash_length
    );

    let hashes: usize = std::env::var("BENCH_HASHES").map_or(20, |v| {
        v.parse()
            .unwrap_or_else(|_| panic!("BENCH_HASHES={v} is not a count"))
    });
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut samples = Vec::with_capacity(hashes);
    for _ in 0..hashes {
        let settings = ArgonSettings::from(shipped.clone());
        let t = Instant::now();
        let status = rt
            .block_on(async { AsyncArgon::hash(SecBuffer::from("correct horse"), settings).await })
            .expect("the hash task panicked");
        let elapsed = t.elapsed();
        assert!(
            matches!(status, ArgonStatus::HashSuccess(_)),
            "the hash failed"
        );
        assert!(
            elapsed >= MIN_PLAUSIBLE_HASH,
            "a hash at the shipped cost took {elapsed:?}, under {MIN_PLAUSIBLE_HASH:?}: the cost was not applied"
        );
        samples.push(elapsed);
    }
    let p = percentiles(&mut samples, 1e3);
    record(&Entry {
        suite: "b5_sign_in",
        case: "argon2id/64MiB/t10/l8/native",
        p50: p.p50,
        p99: p.p99,
        p999: None,
        unit: "ms",
    });
}

fn main() {
    #[cfg(not(target_family = "wasm"))]
    run();
}
