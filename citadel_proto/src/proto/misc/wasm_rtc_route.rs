//! Which route a connected `RtcPeerConnection` uses, read from its statistics: the types of the
//! selected candidate pair's two candidates (a `relay` one belongs to a TURN server).

use std::io;

use js_sys::Reflect;
use wasm_bindgen::{JsCast, JsValue};
use web_sys::RtcPeerConnection;

use super::wasm_rtc::await_js_promise;
use super::wasm_rtc_host::RtcRoute;

fn text(stat: &JsValue, key: &str) -> Option<String> {
    Reflect::get(stat, &key.into()).ok()?.as_string()
}

fn flag(stat: &JsValue, key: &str) -> bool {
    Reflect::get(stat, &key.into()).is_ok_and(|v| v.is_truthy())
}

/// The pair the transport names, or (Firefox names none) the succeeded pair marked selected or
/// nominated.
fn selected_pair(stats: &js_sys::Map) -> Option<JsValue> {
    let mut named = None;
    let mut marked = None;
    stats.for_each(&mut |stat, _| match text(&stat, "type").as_deref() {
        Some("transport") => named = text(&stat, "selectedCandidatePairId").or(named.take()),
        Some("candidate-pair")
            if text(&stat, "state").as_deref() == Some("succeeded")
                && (flag(&stat, "selected") || flag(&stat, "nominated")) =>
        {
            marked = Some(stat)
        }
        _ => {}
    });
    match named {
        Some(id) => Some(stats.get(&id.into())).filter(|pair| pair.is_object()),
        None => marked,
    }
}

pub(super) async fn route_of(pc: &RtcPeerConnection) -> io::Result<RtcRoute> {
    let report = await_js_promise(pc.get_stats()).await?;
    let stats: &js_sys::Map = report.unchecked_ref();
    let pair = selected_pair(stats)
        .ok_or_else(|| io::Error::other("the statistics name no selected candidate pair"))?;
    let relayed = |key: &str| -> io::Result<bool> {
        let candidate = text(&pair, key).map(|id| stats.get(&id.into()));
        let kind = candidate.and_then(|c| text(&c, "candidateType"));
        kind.map(|kind| kind == "relay")
            .ok_or_else(|| io::Error::other(format!("the selected pair has no {key}")))
    };
    Ok(
        match (relayed("localCandidateId")?, relayed("remoteCandidateId")?) {
            (false, false) => RtcRoute::Direct,
            (local, remote) => RtcRoute::Relayed {
                both: local && remote,
            },
        },
    )
}
