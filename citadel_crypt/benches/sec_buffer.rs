//! A `SecBuffer`'s lifetime cost: allocate, lock its pages, wipe and unlock on drop. Packet
//! handling makes one or more per packet (header plaintext, validation), so this runs on every
//! send and receive; the threaded case shows what sessions on several workers pay to share it.
use citadel_types::crypto::SecBuffer;
use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion};
use std::time::{Duration, Instant};

/// A header's plaintext (52 bytes) and a full datagram's.
const LENS: [usize; 2] = [52, 1200];
const THREADS: usize = 8;

fn churn(len: usize, iterations: u64) {
    let payload = vec![0xA5u8; len];
    for _ in 0..iterations {
        black_box(SecBuffer::from(black_box(&payload[..])));
    }
}

fn bench_sec_buffer(c: &mut Criterion) {
    let mut group = c.benchmark_group("sec_buffer");
    for len in LENS {
        group.bench_with_input(BenchmarkId::new("create_drop", len), &len, |b, &len| {
            b.iter_custom(|iterations| {
                let start = Instant::now();
                churn(len, iterations);
                start.elapsed()
            })
        });
        // Time per buffer with THREADS threads making buffers at once: wall time over all buffers.
        group.bench_with_input(
            BenchmarkId::new(format!("create_drop_{THREADS}_threads"), len),
            &len,
            |b, &len| {
                b.iter_custom(|iterations| {
                    let per_thread = iterations.div_ceil(THREADS as u64);
                    let start = Instant::now();
                    std::thread::scope(|scope| {
                        for _ in 0..THREADS {
                            scope.spawn(move || churn(len, per_thread));
                        }
                    });
                    let total = per_thread * THREADS as u64;
                    Duration::from_secs_f64(
                        start.elapsed().as_secs_f64() * iterations as f64 / total as f64,
                    )
                })
            },
        );
    }
    group.finish();
}

criterion_group!(benches, bench_sec_buffer);
criterion_main!(benches);
