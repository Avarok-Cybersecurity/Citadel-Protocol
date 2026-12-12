//! [`PageRtcHost`]: the WebRTC host that holds each `RtcPeerConnection` in this realm. It is
//! the host for a node on a page; a node in a Worker, where `RtcPeerConnection` does not exist,
//! needs a host that reaches a page instead (see `wasm_rtc_host.rs`).
#![allow(unsafe_code)]

use std::cell::RefCell;
use std::io;
use std::sync::Arc;

use citadel_io::tokio::sync::oneshot;
use futures::future::LocalBoxFuture;
use futures::FutureExt;
use wasm_bindgen::closure::Closure;
use wasm_bindgen::{JsCast, JsValue};
use web_sys::{RtcDataChannel, RtcPeerConnection, RtcSdpType, RtcSessionDescriptionInit};

use super::wasm_rtc::{self, await_js_promise, js_err};
use super::wasm_rtc_channel::data_channel;
use super::wasm_rtc_host::{
    RtcChannel, RtcChannelKind, RtcHost, RtcPeer, RtcPeerSpec, RtcRole, RtcRoute,
    SessionDescription,
};

/// Holds peer connections in this realm.
pub struct PageRtcHost;

impl RtcHost for PageRtcHost {
    fn create_peer(&self, spec: RtcPeerSpec) -> io::Result<Box<dyn RtcPeer>> {
        open(spec, false)
    }

    fn create_relay_only_peer(&self, spec: RtcPeerSpec) -> io::Result<Box<dyn RtcPeer>> {
        open(spec, true)
    }
}

fn open(spec: RtcPeerSpec, relay_only: bool) -> io::Result<Box<dyn RtcPeer>> {
    let pc = wasm_rtc::create_peer_connection(&spec.ice_servers, relay_only)?;
    // The initiator's reliable channel exists before its offer, so the SCTP association
    // is negotiated once for both channels; the responder learns of it from the offer.
    let reliable = match spec.role {
        RtcRole::Initiator => Reliable::Local(wasm_rtc::create_reliable_data_channel(&pc)),
        RtcRole::Responder => Reliable::Remote(listen_for_remote_channel(&pc)),
    };
    let unreliable = spec
        .unreliable
        .then(|| wasm_rtc::create_unreliable_data_channel(&pc));
    Ok(Box::new(PagePeer {
        pc: Arc::new(pc),
        reliable: RefCell::new(Some(reliable)),
        unreliable: RefCell::new(unreliable),
    }))
}

/// The responder's reliable channel: announced by `ondatachannel`, which is listened to from
/// the moment the connection exists, so an early announcement is not missed. Dropping it stops the
/// listening: the remote end may announce more channels for as long as the connection lives.
struct RemoteChannel {
    pc: RtcPeerConnection,
    rx: oneshot::Receiver<RtcDataChannel>,
    _listener: Closure<dyn FnMut(web_sys::RtcDataChannelEvent)>,
}

impl Drop for RemoteChannel {
    fn drop(&mut self) {
        self.pc.set_ondatachannel(None);
    }
}

enum Reliable {
    Local(RtcDataChannel),
    Remote(RemoteChannel),
}

fn listen_for_remote_channel(pc: &RtcPeerConnection) -> RemoteChannel {
    let (tx, rx) = oneshot::channel();
    let mut tx = Some(tx);
    let listener = Closure::wrap(Box::new(move |event: web_sys::RtcDataChannelEvent| {
        if let Some(tx) = tx.take() {
            let _ = tx.send(event.channel());
        }
    }) as Box<dyn FnMut(web_sys::RtcDataChannelEvent)>);
    pc.set_ondatachannel(Some(listener.as_ref().unchecked_ref()));
    RemoteChannel {
        pc: pc.clone(),
        rx,
        _listener: listener,
    }
}

struct PagePeer {
    pc: Arc<RtcPeerConnection>,
    reliable: RefCell<Option<Reliable>>,
    unreliable: RefCell<Option<RtcDataChannel>>,
}

impl Drop for PagePeer {
    fn drop(&mut self) {
        // Channels that opened hold the connection; one nothing else holds is closed now
        // rather than left to the garbage collector.
        if Arc::strong_count(&self.pc) == 1 {
            self.pc.close();
        }
    }
}

fn description(kind: RtcSdpType, sdp: &str) -> RtcSessionDescriptionInit {
    let desc = RtcSessionDescriptionInit::new(kind);
    desc.set_sdp(sdp);
    desc
}

fn sdp_of(value: &JsValue) -> io::Result<String> {
    js_sys::Reflect::get(value, &JsValue::from_str("sdp"))
        .map_err(js_err)?
        .as_string()
        .ok_or_else(|| io::Error::other("the session description has no SDP"))
}

impl PagePeer {
    async fn offer(&self) -> io::Result<SessionDescription> {
        let sdp = sdp_of(&await_js_promise(self.pc.create_offer()).await?)?;
        wasm_rtc::set_local_description(&self.pc, &description(RtcSdpType::Offer, &sdp)).await?;
        let ice_candidates = wasm_rtc::gather_ice_candidates(&self.pc).await?;
        Ok(SessionDescription {
            sdp,
            ice_candidates,
        })
    }

    async fn accept(&self, offer: SessionDescription) -> io::Result<SessionDescription> {
        let remote = description(RtcSdpType::Offer, &offer.sdp);
        wasm_rtc::set_remote_description(&self.pc, &remote).await?;
        wasm_rtc::add_ice_candidates(&self.pc, &offer.ice_candidates).await?;
        let sdp = sdp_of(&await_js_promise(self.pc.create_answer()).await?)?;
        wasm_rtc::set_local_description(&self.pc, &description(RtcSdpType::Answer, &sdp)).await?;
        let ice_candidates = wasm_rtc::gather_ice_candidates(&self.pc).await?;
        Ok(SessionDescription {
            sdp,
            ice_candidates,
        })
    }

    async fn apply(&self, answer: SessionDescription) -> io::Result<()> {
        let remote = description(RtcSdpType::Answer, &answer.sdp);
        wasm_rtc::set_remote_description(&self.pc, &remote).await?;
        wasm_rtc::add_ice_candidates(&self.pc, &answer.ice_candidates).await
    }

    async fn open(&self, kind: RtcChannelKind) -> io::Result<RtcChannel> {
        let not_offered = || io::Error::other(format!("no {kind:?} channel on this connection"));
        let dc = match kind {
            RtcChannelKind::Reliable => {
                let reliable = self.reliable.borrow_mut().take();
                match reliable {
                    Some(Reliable::Local(dc)) => dc,
                    Some(Reliable::Remote(mut remote)) => (&mut remote.rx).await.map_err(|_| {
                        io::Error::other("the connection closed before its channel")
                    })?,
                    None => return Err(not_offered()),
                }
            }
            RtcChannelKind::Unreliable => self
                .unreliable
                .borrow_mut()
                .take()
                .ok_or_else(not_offered)?,
        };
        wasm_rtc::wait_for_datachannel_open(&dc).await?;
        Ok(data_channel(dc, self.pc.clone()))
    }
}

impl RtcPeer for PagePeer {
    fn create_offer(&self) -> LocalBoxFuture<'_, io::Result<SessionDescription>> {
        self.offer().boxed_local()
    }

    fn accept_offer(
        &self,
        offer: SessionDescription,
    ) -> LocalBoxFuture<'_, io::Result<SessionDescription>> {
        self.accept(offer).boxed_local()
    }

    fn apply_answer(&self, answer: SessionDescription) -> LocalBoxFuture<'_, io::Result<()>> {
        self.apply(answer).boxed_local()
    }

    fn open_channel(&self, kind: RtcChannelKind) -> LocalBoxFuture<'_, io::Result<RtcChannel>> {
        self.open(kind).boxed_local()
    }

    fn route(&self) -> LocalBoxFuture<'_, io::Result<RtcRoute>> {
        super::wasm_rtc_route::route_of(&self.pc).boxed_local()
    }
}
