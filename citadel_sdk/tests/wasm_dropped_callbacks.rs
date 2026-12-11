//! A connect that fails, or that its caller stops waiting for, leaves nothing for the browser to
//! call back into.
//!
//! A browser sends `close` after the `error` of a failed WebSocket, and settles a promise whether
//! or not anyone still waits for it. When the callback was already freed, that call threw "closure
//! invoked recursively or after being dropped" into the worker, and the in-page agent restarted
//! each time the network dropped.
//!
//! Runs in a dedicated Worker, as the agent does, against `ci/wasm_websocket_peers.py`:
//! `cargo make test-wasm-dropped-callbacks`.
#![cfg(target_family = "wasm")]

#[path = "common_wasm/uncaught.rs"]
mod uncaught;

use citadel_io::tokio::io::{AsyncReadExt, AsyncWriteExt};
use citadel_sdk::prelude::{WasmWebSocketStream, WasmWebTransportStream};
use futures::FutureExt;
use std::time::Duration;
use uncaught::Uncaught;
use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_dedicated_worker);

const REFUSES: &str = "ws://127.0.0.1:25529/";
const HANGS_UP: &str = "ws://127.0.0.1:25531/";
const STALLS: &str = "ws://127.0.0.1:25532/";
const ECHOES: &str = "ws://127.0.0.1:25533/";
/// Nothing speaks QUIC here.
const NO_WEBTRANSPORT: &str = "https://127.0.0.1:25529/";

/// The module still connects and carries bytes.
async fn assert_still_usable() {
    let mut stream = WasmWebSocketStream::connect(ECHOES).await.expect("connect");
    let mut echoed = [0u8; 5];
    stream.write_all(b"still").await.expect("write");
    stream.read_exact(&mut echoed).await.expect("read");
    assert_eq!(&echoed, b"still");
}

#[wasm_bindgen_test]
async fn a_refused_connect_is_only_an_error_to_its_caller() {
    let uncaught = Uncaught::watch();
    assert!(WasmWebSocketStream::connect(REFUSES).await.is_err());
    uncaught.assert_none("a refused connect").await;
    assert_still_usable().await;
}

#[wasm_bindgen_test]
async fn a_host_that_hangs_up_is_only_an_error_to_its_caller() {
    let uncaught = Uncaught::watch();
    assert!(WasmWebSocketStream::connect(HANGS_UP).await.is_err());
    uncaught.assert_none("a host that hung up").await;
    assert_still_usable().await;
}

#[wasm_bindgen_test]
async fn a_connect_dropped_midway_is_never_called_back() {
    let uncaught = Uncaught::watch();
    let midway = citadel_io::time::timeout(
        Duration::from_millis(100),
        WasmWebSocketStream::connect(STALLS),
    );
    assert!(midway.await.is_err(), "the stalled host answered");
    uncaught.assert_none("a connect dropped midway").await;
    assert_still_usable().await;
}

#[wasm_bindgen_test]
async fn an_open_stream_closes_and_drops_quietly() {
    let uncaught = Uncaught::watch();
    assert_still_usable().await;
    let mut stream = WasmWebSocketStream::connect(ECHOES).await.expect("connect");
    stream.shutdown().await.expect("shutdown");
    let mut rest = Vec::new();
    let _ended = stream.read_to_end(&mut rest).await.expect("the close");
    drop(stream);
    uncaught.assert_none("a stream closed and dropped").await;
}

#[wasm_bindgen_test]
async fn a_webtransport_dial_dropped_midway_is_never_called_back() {
    if !WasmWebTransportStream::supported() {
        console_log!("NOT TESTED: this browser has no WebTransport");
        return;
    }
    let uncaught = Uncaught::watch();
    let dropped = WasmWebTransportStream::connect(NO_WEBTRANSPORT).now_or_never();
    assert!(dropped.is_none(), "the dial ended at once");
    // The same dial made later, waited for: once it has failed, so has the dropped one.
    assert!(WasmWebTransportStream::connect(NO_WEBTRANSPORT)
        .await
        .is_err());
    uncaught
        .assert_none("a WebTransport dial dropped midway")
        .await;
    assert_still_usable().await;
}
