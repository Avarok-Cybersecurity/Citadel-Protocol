//! A peer connection outlives the callbacks of the steps that opened it, and the browser must find
//! none of them freed: the WebRTC half of `wasm_dropped_callbacks`.
//!
//! Runs on a page, the only realm with `RTCPeerConnection`:
//! `cargo make test-wasm-dropped-callbacks`.
#![cfg(target_family = "wasm")]

#[path = "common_wasm/uncaught.rs"]
mod uncaught;

use citadel_sdk::prelude::*;
use futures::FutureExt;
use std::task::Poll;
use uncaught::Uncaught;
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;
use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_browser);

/// The remote end: offers one channel, and opens a second once the first is up.
const REMOTE: &str = r#"(() => {
    const pc = new RTCPeerConnection();
    const opened = (dc) => new Promise((done) => { dc.onopen = () => done(); });
    const first = opened(pc.createDataChannel("citadel"));
    return {
        offer: async () => {
            const gathered = new Promise((done) => {
                pc.onicecandidate = (e) => { if (!e.candidate) done(); };
            });
            await pc.setLocalDescription(await pc.createOffer());
            await gathered;
            return pc.localDescription.sdp;
        },
        open_another: async (sdp) => {
            await pc.setRemoteDescription({ type: "answer", sdp });
            await first;
            await opened(pc.createDataChannel("another"));
        },
    };
})()"#;

async fn call(target: &JsValue, method: &str, args: &[&str]) -> JsValue {
    let function = js_sys::Reflect::get(target, &method.into()).expect("method");
    let function: js_sys::Function = function.dyn_into().expect("function");
    let args: js_sys::Array = args.iter().map(|arg| JsValue::from_str(arg)).collect();
    let promise = function.apply(target, &args).expect("call");
    JsFuture::from(promise.unchecked_into::<js_sys::Promise>())
        .await
        .unwrap_or_else(|err| panic!("{method}: {err:?}"))
}

fn peer(role: RtcRole) -> Box<dyn RtcPeer> {
    let spec = RtcPeerSpec {
        ice_servers: vec![],
        role,
        unreliable: false,
    };
    PageRtcHost.create_peer(spec).expect("peer connection")
}

/// `sdp` with the candidates its gathering reported, as a browser writes them into it.
fn with_candidates(answer: &SessionDescription) -> String {
    let lines = answer
        .ice_candidates
        .iter()
        .filter(|c| !c.candidate.is_empty())
        .map(|c| format!("a={}\r\n", c.candidate));
    std::iter::once(answer.sdp.clone()).chain(lines).collect()
}

#[wasm_bindgen_test]
async fn a_second_remote_channel_finds_no_freed_listener() {
    let uncaught = Uncaught::watch();
    let remote = js_sys::eval(REMOTE).expect("the remote end");
    let offer = SessionDescription {
        sdp: call(&remote, "offer", &[]).await.as_string().expect("sdp"),
        ice_candidates: vec![],
    };
    let local = peer(RtcRole::Responder);
    let answer = local.accept_offer(offer).await.expect("answer");
    let answer = with_candidates(&answer);
    let args = [answer.as_str()];
    let (channel, _) = futures::join!(
        local.open_channel(RtcChannelKind::Reliable),
        call(&remote, "open_another", &args),
    );
    let _channel = channel.expect("the first channel");
    uncaught.assert_none("a second remote channel").await;
}

#[wasm_bindgen_test]
async fn gathering_dropped_midway_is_never_called_back() {
    let uncaught = Uncaught::watch();
    let peer = peer(RtcRole::Initiator);
    {
        let mut offer = peer.create_offer();
        // It waits for createOffer, for setLocalDescription, then for the candidates.
        let mut waits = 0;
        futures::future::poll_fn(|cx| {
            if let Poll::Ready(offer) = offer.poll_unpin(cx) {
                panic!("gathering ended first: {offer:?}");
            }
            waits += 1;
            match waits {
                3 => Poll::Ready(()),
                _ => Poll::Pending,
            }
        })
        .await;
    }
    uncaught.assert_none("gathering dropped midway").await;
}
