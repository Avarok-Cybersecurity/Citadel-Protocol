//! Criterion micro-benchmarks for the Citadel per-message and per-wave crypto hot paths.
//!
//! Establishes the Phase-0 baseline for the optimization sweep:
//! - `protect_message_packet` / `validate_message_packet` — the per-message AEAD+ratchet path
//!   (AES-GCM, ChaCha20-Poly1305, Ascon-80pq; Standard and Extreme), which dominates messaging
//!   throughput. Each iteration seals or opens its own packet.
//! - `protect_message_packet_unsized` — the same seal of a packet with no room for the crypto.
//! - `par_scramble_encrypt_group` — the per-wave file-transfer encrypt path, across payload sizes.
//!
//! Run: `cargo bench -p citadel_crypt --bench crypto_hot_path`

#[path = "common/mod.rs"]
mod common;

use bytes::{BufMut, BytesMut};
use citadel_crypt::ratchets::Ratchet;
use citadel_crypt::scramble::crypt_splitter::{par_scramble_encrypt_group, WaveBinding};
use citadel_types::crypto::{EncryptionAlgorithm, SecurityLevel};
use citadel_types::proto::{ObjectId, TransferType};
use common::make_ratchets;
use criterion::{
    black_box, criterion_group, criterion_main, BatchSize, BenchmarkId, Criterion, Throughput,
};

const HEADER_LEN: usize = 50;
const MSG_LENS: [usize; 2] = [256, 1150];

/// `[header | plaintext]` with the given capacity.
fn plaintext_packet(msg_len: usize, capacity: usize) -> BytesMut {
    let mut p = BytesMut::with_capacity(capacity);
    for x in 0..HEADER_LEN {
        p.put_u8(x as u8);
    }
    p.put_bytes(0xAB, msg_len);
    p
}

/// A packet sized as the crafters size one: room for every layer's PID, tag and nonce trailer.
fn presized_packet(ratchet: &impl Ratchet, sec: SecurityLevel, msg_len: usize) -> BytesMut {
    let capacity = ratchet
        .protected_packet_capacity(Some(sec), HEADER_LEN, msg_len)
        .unwrap();
    plaintext_packet(msg_len, capacity)
}

const ALGOS: &[(&str, EncryptionAlgorithm)] = &[
    ("aes_gcm_256", EncryptionAlgorithm::AES_GCM_256),
    ("chacha20_poly1305", EncryptionAlgorithm::ChaCha20Poly_1305),
    ("ascon80pq", EncryptionAlgorithm::Ascon80pq),
];

const LEVELS: &[(&str, SecurityLevel)] = &[
    ("standard", SecurityLevel::Standard),
    ("extreme", SecurityLevel::Extreme),
];

/// Each iteration seals a freshly built packet, presized as the crafters build it, so the
/// measurement is the seal and nothing the template's own allocation adds.
fn bench_protect(c: &mut Criterion) {
    let mut group = c.benchmark_group("protect_message_packet");
    for (level_name, sec) in LEVELS {
        for (name, enc) in ALGOS {
            let (alice, _bob) = make_ratchets(*enc, *sec);
            for msg_len in MSG_LENS {
                group.throughput(Throughput::Bytes(msg_len as u64));
                let id = BenchmarkId::new(format!("{name}/{level_name}"), msg_len);
                group.bench_function(id, |b| {
                    b.iter_batched(
                        || presized_packet(&alice, *sec, msg_len),
                        |mut pkt| {
                            alice
                                .protect_message_packet(Some(*sec), HEADER_LEN, &mut pkt)
                                .unwrap();
                            black_box(pkt)
                        },
                        BatchSize::SmallInput,
                    )
                });
            }
        }
    }
    group.finish();
}

/// The seal of a packet built with room for its header and payload only, as most crafters built
/// them before they were presized: whatever the seal then reallocates is in this number.
fn bench_protect_unsized(c: &mut Criterion) {
    let sec = SecurityLevel::Standard;
    let mut group = c.benchmark_group("protect_message_packet_unsized");
    let (alice, _bob) = make_ratchets(EncryptionAlgorithm::AES_GCM_256, sec);
    for msg_len in MSG_LENS {
        group.throughput(Throughput::Bytes(msg_len as u64));
        group.bench_function(BenchmarkId::new("aes_gcm_256", msg_len), |b| {
            b.iter_batched(
                || plaintext_packet(msg_len, HEADER_LEN + msg_len),
                |mut pkt| {
                    alice
                        .protect_message_packet(Some(sec), HEADER_LEN, &mut pkt)
                        .unwrap();
                    black_box(pkt)
                },
                BatchSize::SmallInput,
            )
        });
    }
    group.finish();
}

/// Each iteration opens a packet sealed for it in the untimed setup: the receiver's anti-replay
/// window accepts a packet id once, so opening one sealed packet again would be refused.
fn bench_validate(c: &mut Criterion) {
    let mut group = c.benchmark_group("validate_message_packet");
    for (level_name, sec) in LEVELS {
        for (name, enc) in ALGOS {
            let (alice, bob) = make_ratchets(*enc, *sec);
            for msg_len in MSG_LENS {
                group.throughput(Throughput::Bytes(msg_len as u64));
                let id = BenchmarkId::new(format!("{name}/{level_name}"), msg_len);
                group.bench_function(id, |b| {
                    b.iter_batched(
                        || {
                            let mut p = presized_packet(&alice, *sec, msg_len);
                            alice
                                .protect_message_packet(Some(*sec), HEADER_LEN, &mut p)
                                .unwrap();
                            let header = p.split_to(HEADER_LEN);
                            (header, p)
                        },
                        |(header, mut payload)| {
                            bob.validate_message_packet(Some(*sec), &header[..], &mut payload)
                                .unwrap();
                            black_box(payload)
                        },
                        BatchSize::SmallInput,
                    )
                });
            }
        }
    }
    group.finish();
}

fn bench_scramble(c: &mut Criterion) {
    let sec = SecurityLevel::Standard;
    let (alice, _bob) = make_ratchets(EncryptionAlgorithm::AES_GCM_256, sec);
    let mut group = c.benchmark_group("scramble_encrypt_group/aes_gcm_256");
    for size in [16 * 1024usize, 256 * 1024, 1024 * 1024] {
        let data = vec![0xCDu8; size];
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(BenchmarkId::from_parameter(size), &data, |b, data| {
            b.iter(|| {
                let dev = par_scramble_encrypt_group::<_, _, _, HEADER_LEN>(
                    &data[..],
                    sec,
                    &alice,
                    None,
                    HEADER_LEN,
                    0,
                    ObjectId::zero(),
                    0,
                    TransferType::FileTransfer,
                    WaveBinding::Bound,
                    |_v, _e, _o, _c, buf: &mut BytesMut| {
                        for x in 0..HEADER_LEN {
                            buf.put_u8(x as u8);
                        }
                    },
                )
                .unwrap();
                black_box(dev)
            })
        });
    }
    group.finish();
}

criterion_group!(
    benches,
    bench_protect,
    bench_protect_unsized,
    bench_validate,
    bench_scramble
);
criterion_main!(benches);
