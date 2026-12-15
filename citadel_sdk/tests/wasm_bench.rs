//! B6: the SDK's crypto as the browser runs it (wasm32, simd128), timed in Node.
//!
//! Each case prints one `BENCH_JSON {...}` line; `ci/wasm-bench.sh` runs this under
//! `wasm-pack test --node --release`, adds the commit, runner and load, and appends the lines to
//! bench/history.jsonl with the artefact's size. A pass/fail test it is not: every case asserts only
//! that the operation succeeded.

#![cfg(target_family = "wasm")]

#[path = "../../citadel_crypt/benches/common/mod.rs"]
mod common;

use bytes::{BufMut, BytesMut};
use citadel_crypt::argon::argon_container::{
    ArgonDefaultServerSettings, ArgonSettings, ArgonStatus, AsyncArgon,
};
use citadel_crypt::ratchets::Ratchet;
use citadel_sdk::prelude::*;
use wasm_bindgen::JsCast;
use wasm_bindgen_test::*;

const HEADER_LEN: usize = 50;
const MSG_LEN: usize = 1000;
const ROUNDS: usize = 2000;
const SEC: SecurityLevel = SecurityLevel::Standard;

fn now_ms() -> f64 {
    let perf = js_sys::Reflect::get(&js_sys::global(), &"performance".into()).unwrap();
    let now: js_sys::Function = js_sys::Reflect::get(&perf, &"now".into())
        .unwrap()
        .dyn_into()
        .unwrap();
    now.call0(&perf).unwrap().as_f64().unwrap()
}

fn report(case: &str, unit: &str, mut samples: Vec<f64>) {
    samples.sort_by(f64::total_cmp);
    let at = |p: f64| {
        samples[((p * (samples.len() as f64 - 1.0)).round() as usize).min(samples.len() - 1)]
    };
    web_sys::console::log_1(
        &format!(
            "BENCH_JSON {{\"suite\":\"b6_wasm\",\"case\":\"{case}\",\"p50\":{:.3},\"p99\":{:.3},\"p999\":null,\"unit\":\"{unit}\"}}",
            at(0.5),
            at(0.99)
        )
        .into(),
    );
}

fn packet() -> BytesMut {
    let mut p = BytesMut::with_capacity(HEADER_LEN + MSG_LEN + 256);
    p.put_bytes(7, HEADER_LEN);
    p.put_bytes(0xAB, MSG_LEN);
    p
}

fn aead(name: &str, enc: EncryptionAlgorithm) {
    let (alice, bob) = common::make_ratchets(enc, SEC);
    let (mut seal, mut open) = (Vec::with_capacity(ROUNDS), Vec::with_capacity(ROUNDS));
    for _ in 0..ROUNDS {
        let mut p = packet();
        let t = now_ms();
        alice
            .protect_message_packet(Some(SEC), HEADER_LEN, &mut p)
            .unwrap();
        seal.push((now_ms() - t) * 1e3);
        let header = p.split_to(HEADER_LEN);
        let t = now_ms();
        bob.validate_message_packet(Some(SEC), &header[..], &mut p)
            .unwrap();
        open.push((now_ms() - t) * 1e3);
    }
    report(&format!("seal/{name}/1000B"), "us", seal);
    report(&format!("open/{name}/1000B"), "us", open);
}

#[wasm_bindgen_test]
fn aead_aes_gcm() {
    aead("aes_gcm_256", EncryptionAlgorithm::AES_GCM_256);
}

#[wasm_bindgen_test]
fn aead_chacha() {
    aead("chacha20_poly1305", EncryptionAlgorithm::ChaCha20Poly_1305);
}

/// The sign-in hash at the shipped cost, serial lanes, on the page's thread.
#[wasm_bindgen_test]
async fn argon2_shipped_cost() {
    let mut samples = Vec::new();
    for _ in 0..3 {
        let settings = ArgonSettings::from(ArgonDefaultServerSettings::default());
        let t = now_ms();
        let status = AsyncArgon::hash(SecBuffer::from("correct horse"), settings)
            .await
            .unwrap();
        samples.push(now_ms() - t);
        assert!(matches!(status, ArgonStatus::HashSuccess(_)));
    }
    report("argon2id/64MiB/t10/l8/serial", "ms", samples);
}
