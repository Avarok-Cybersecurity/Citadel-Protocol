//! An `RTCDataChannel` held in this realm, as an [`RtcChannel`]: the page host's channels.
#![allow(unsafe_code)]

use std::cell::Cell;
use std::io;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use citadel_io::tokio::sync::mpsc::{unbounded_channel, UnboundedSender};
use wasm_bindgen::closure::Closure;
use wasm_bindgen::JsCast;
use web_sys::{RtcDataChannel, RtcDataChannelState, RtcPeerConnection};

use super::wasm_rtc_host::{RtcChannel, RtcChannelEvent, RtcChannelSender};

/// How much the browser may hold unsent before its channel takes no more: a few datagrams. What
/// waits there can no longer be overtaken or left out.
const MAX_BUFFERED: u32 = 4 * 1024;

/// The channel, its listeners and the connection it rides on, kept alive together.
struct DataChannelSender {
    dc: RtcDataChannel,
    _onmessage: Closure<dyn FnMut(web_sys::MessageEvent)>,
    _onerror: Closure<dyn FnMut(web_sys::Event)>,
    _onclose: Closure<dyn FnMut(web_sys::Event)>,
    _onbufferedamountlow: Closure<dyn FnMut(web_sys::Event)>,
    /// Who waits for the browser to have sent what it holds.
    waiting: Rc<Cell<Option<Waker>>>,
    /// The connection is garbage once nothing holds it; its channels die with it.
    _peer_connection: Arc<RtcPeerConnection>,
}

impl RtcChannelSender for DataChannelSender {
    fn send(&self, bytes: &[u8]) -> io::Result<()> {
        self.dc
            .send_with_u8_array(bytes)
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, format!("{e:?}")))
    }

    fn poll_ready(&self, cx: &mut Context<'_>) -> Poll<()> {
        let open = self.dc.ready_state() == RtcDataChannelState::Open;
        if !open || self.dc.buffered_amount() <= MAX_BUFFERED {
            return Poll::Ready(());
        }
        self.waiting.set(Some(cx.waker().clone()));
        Poll::Pending
    }

    fn close(&self) {
        self.dc.close();
    }
}

impl Drop for DataChannelSender {
    fn drop(&mut self) {
        self.dc.set_onmessage(None);
        self.dc.set_onerror(None);
        self.dc.set_onclose(None);
        self.dc.set_onbufferedamountlow(None);
        self.dc.close();
    }
}

fn report(tx: &UnboundedSender<RtcChannelEvent>, event: RtcChannelEvent) {
    let _ = tx.send(event);
}

/// Wraps an open `dc` (see `PageRtcHost`), reporting each message, error and close.
pub(crate) fn data_channel(dc: RtcDataChannel, pc: Arc<RtcPeerConnection>) -> RtcChannel {
    dc.set_binary_type(web_sys::RtcDataChannelType::Arraybuffer);
    let (tx, events) = unbounded_channel();

    let on_message = tx.clone();
    let onmessage = Closure::wrap(Box::new(move |event: web_sys::MessageEvent| {
        if let Ok(buffer) = event.data().dyn_into::<js_sys::ArrayBuffer>() {
            let bytes = js_sys::Uint8Array::new(&buffer).to_vec();
            report(&on_message, RtcChannelEvent::Message(bytes));
        }
    }) as Box<dyn FnMut(web_sys::MessageEvent)>);
    dc.set_onmessage(Some(onmessage.as_ref().unchecked_ref()));

    let on_error = tx.clone();
    let onerror = Closure::wrap(Box::new(move |_: web_sys::Event| {
        report(
            &on_error,
            RtcChannelEvent::Error("DataChannel error".into()),
        );
    }) as Box<dyn FnMut(web_sys::Event)>);
    dc.set_onerror(Some(onerror.as_ref().unchecked_ref()));

    let waiting: Rc<Cell<Option<Waker>>> = Rc::default();
    let wake = |waiting: &Cell<Option<Waker>>| {
        if let Some(waker) = waiting.take() {
            waker.wake();
        }
    };
    let sent = waiting.clone();
    let onbufferedamountlow = Closure::wrap(
        Box::new(move |_: web_sys::Event| wake(&sent)) as Box<dyn FnMut(web_sys::Event)>
    );
    dc.set_buffered_amount_low_threshold(MAX_BUFFERED);
    dc.set_onbufferedamountlow(Some(onbufferedamountlow.as_ref().unchecked_ref()));

    let ended = waiting.clone();
    let onclose = Closure::wrap(Box::new(move |_: web_sys::Event| {
        wake(&ended);
        report(&tx, RtcChannelEvent::Closed);
    }) as Box<dyn FnMut(web_sys::Event)>);
    dc.set_onclose(Some(onclose.as_ref().unchecked_ref()));

    RtcChannel {
        sender: Rc::new(DataChannelSender {
            dc,
            _onmessage: onmessage,
            _onerror: onerror,
            _onclose: onclose,
            _onbufferedamountlow: onbufferedamountlow,
            waiting,
            _peer_connection: pc,
        }),
        events,
    }
}
