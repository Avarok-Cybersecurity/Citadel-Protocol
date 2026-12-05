//! A browser client reaches a native server over WebTransport (R6, S4).
//!
//! The client's WebSocket URL names a port nothing listens on, and its routes send the server to
//! the `wasm_test_server`'s WebTransport listener, so a session that connects at all crossed
//! WebTransport. Chrome accepts the server's per-run self-signed key through the SPKI hash the
//! Makefile task passes it; nothing in the SDK skips verification.
//!
//! Controls: without the routes only the closed WebSocket is dialled and the session fails
//! ("WebSocket error"); without the SPKI trust Chrome refuses the server's key ("Opening
//! handshake failed"), so the browser does verify the WebTransport TLS.
//!
//! Run via: `cargo make test-wasm-webtransport`
#![cfg(target_family = "wasm")]

use citadel_sdk::prefabs::client::single_connection::SingleClientServerConnectionKernel;
use citadel_sdk::prefabs::client::DefaultServerConnectionSettingsBuilder;
use citadel_sdk::prelude::*;
use std::time::Duration;
use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_browser);

const SERVER: &str = "127.0.0.1:25522";
/// Nothing listens here: the WebSocket route is closed.
const CLOSED_WEBSOCKET: &str = "ws://127.0.0.1:25529/";
const WEBTRANSPORT: &str = "https://127.0.0.1:25524/";

#[wasm_bindgen_test]
async fn a_browser_session_rides_webtransport() {
    citadel_logging::setup_log();
    assert!(
        WasmWebTransportStream::supported(),
        "the test browser has no WebTransport"
    );

    let settings = DefaultServerConnectionSettingsBuilder::transient(
        SERVER,
        CertVerification::SelfSignedAccepted,
    )
    .with_udp_mode(UdpMode::Disabled)
    .build()
    .expect("build settings");
    let kernel = SingleClientServerConnectionKernel::new(settings, |conn| async move {
        log::info!("Connected over WebTransport: cid={}", conn.cid);
        conn.remote.shutdown_kernel().await
    });

    let config = WasmClientConfig {
        use_tls: false,
        endpoint: Some(CLOSED_WEBSOCKET.to_string()),
        pre_built_stream: None,
        rtc_host: std::sync::Arc::new(NoRtcHost),
        webtransport: None,
    };
    let routes = WebTransportRoutes::new(
        |_websocket: &WebSocketEndpoint| WebTransportEndpoint::parse(WEBTRANSPORT).ok(),
        // A head start longer than the test: the WebSocket is dialled only if WebTransport fails.
        Duration::from_secs(600),
        WebTransportTimings {
            keep_alive: Duration::from_secs(2),
            max_idle: Duration::from_secs(10),
        },
    );
    let client = DefaultNodeBuilder::default()
        .with_link_manager(LinkManagerMode::Legacy)
        .with_stun_servers(citadel_sdk::test_common::LOCALHOST_STUN_SERVERS)
        .with_direct_path(citadel_sdk::prelude::DirectPathPolicy::CONSERVATIVE)
        .with_max_security_level(citadel_sdk::test_common::localhost_max_security_level())
        .with_node_type(NodeType::Peer)
        .with_client_config(config)
        .with_webtransport_routes(routes)
        .build(kernel)
        .expect("build client");

    if let Err(err) = client.await {
        console_log!("the session failed: {err:?}");
        panic!("the session did not cross WebTransport: {err:?}");
    }
}
