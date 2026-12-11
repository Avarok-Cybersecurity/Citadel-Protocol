//! The browser's WebTransport as a C2S byte stream (R6, S4): one bidirectional stream of one
//! session, read and written through the page's `WebTransport` object. The bindings are this
//! module's own `wasm_bindgen` externs, so no unstable `web_sys` API is needed.
//!
//! Reads pull one chunk at a time from the stream's reader; a write is accepted once the previous
//! one has settled, which is the stream's backpressure. The TLS is the browser's, verified for
//! the URL's host as for `wss://`.
#![allow(unsafe_code)]

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use citadel_io::tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use js_sys::{Promise, Reflect, Uint8Array};
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;

use super::wasm_promise::settle;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_name = WebTransport)]
    type JsWebTransport;
    #[wasm_bindgen(constructor, js_class = "WebTransport", catch)]
    fn new(url: &str) -> Result<JsWebTransport, JsValue>;
    #[wasm_bindgen(method, getter)]
    fn ready(this: &JsWebTransport) -> Promise;
    #[wasm_bindgen(method, getter)]
    fn closed(this: &JsWebTransport) -> Promise;
    #[wasm_bindgen(method, js_name = createBidirectionalStream)]
    fn create_bidirectional_stream(this: &JsWebTransport) -> Promise;
    #[wasm_bindgen(method)]
    fn close(this: &JsWebTransport);
}

type Settling = Pin<Box<dyn Future<Output = Result<JsValue, JsValue>>>>;

/// A browser WebTransport session's bidirectional stream.
pub struct WasmWebTransportStream {
    transport: JsWebTransport,
    reader: JsValue,
    writer: JsValue,
    read_buf: VecDeque<u8>,
    ended: bool,
    reading: Option<Settling>,
    writing: Option<Settling>,
    closing: Option<Settling>,
}

// SAFETY: WASM is single-threaded; the JS handles are only touched on that one thread.
unsafe impl Send for WasmWebTransportStream {}
unsafe impl Sync for WasmWebTransportStream {}
impl Unpin for WasmWebTransportStream {}

fn js_error(what: &str, err: JsValue) -> io::Error {
    io::Error::other(format!("{what}: {err:?}"))
}

fn call(target: &JsValue, method: &str, args: &[&JsValue]) -> Result<JsValue, JsValue> {
    let function: js_sys::Function = Reflect::get(target, &method.into())?.dyn_into()?;
    let args: js_sys::Array = args.iter().map(|arg| (*arg).clone()).collect();
    function.apply(target, &args)
}

impl WasmWebTransportStream {
    /// Whether this page can open WebTransport at all.
    pub fn supported() -> bool {
        Reflect::has(&js_sys::global(), &"WebTransport".into()).unwrap_or(false)
    }

    /// Opens a session to `url` and its one bidirectional stream.
    pub async fn connect(url: &str) -> io::Result<Self> {
        if !Self::supported() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "this browser has no WebTransport",
            ));
        }
        let transport = JsWebTransport::new(url).map_err(|e| js_error("WebTransport", e))?;
        // Every failure of the session is read off `ready` and the stream. `closed` rejects beside
        // them, and Firefox and WebKit report that to the page unless something handles it.
        drop(JsFuture::from(transport.closed()));
        let refused = |e| io::Error::new(io::ErrorKind::ConnectionRefused, format!("{url}: {e:?}"));
        settle(transport.ready()).await.map_err(refused)?;
        let pair = settle(transport.create_bidirectional_stream())
            .await
            .map_err(|e| js_error("createBidirectionalStream", e))?;
        let readable =
            Reflect::get(&pair, &"readable".into()).map_err(|e| js_error("readable", e))?;
        let writable =
            Reflect::get(&pair, &"writable".into()).map_err(|e| js_error("writable", e))?;
        let reader = call(&readable, "getReader", &[]).map_err(|e| js_error("getReader", e))?;
        let writer = call(&writable, "getWriter", &[]).map_err(|e| js_error("getWriter", e))?;
        Ok(Self {
            transport,
            reader,
            writer,
            read_buf: VecDeque::new(),
            ended: false,
            reading: None,
            writing: None,
            closing: None,
        })
    }

    fn promise(target: &JsValue, method: &str, args: &[&JsValue]) -> io::Result<Settling> {
        let promise: Promise = call(target, method, args)
            .and_then(|value| value.dyn_into())
            .map_err(|e| js_error(method, e))?;
        Ok(Box::pin(settle(promise)))
    }

    /// Drives the write in flight, if any, to its end.
    fn poll_written(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(writing) = self.writing.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        let settled = std::task::ready!(writing.as_mut().poll(cx));
        self.writing = None;
        Poll::Ready(settled.map(|_| ()).map_err(|e| js_error("write", e)))
    }
}

impl Drop for WasmWebTransportStream {
    fn drop(&mut self) {
        self.transport.close();
    }
}

impl AsyncRead for WasmWebTransportStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.read_buf.is_empty() {
                let n = buf.remaining().min(self.read_buf.len());
                let chunk: Vec<u8> = self.read_buf.drain(..n).collect();
                buf.put_slice(&chunk);
                return Poll::Ready(Ok(()));
            }
            if self.ended {
                return Poll::Ready(Ok(()));
            }
            if self.reading.is_none() {
                let reader = self.reader.clone();
                self.reading = Some(Self::promise(&reader, "read", &[])?);
            }
            let reading = self.reading.as_mut().expect("set above");
            let settled = std::task::ready!(reading.as_mut().poll(cx));
            self.reading = None;
            let result = settled.map_err(|e| js_error("read", e))?;
            let done = Reflect::get(&result, &"done".into())
                .map(|d| d.as_bool() == Some(true))
                .map_err(|e| js_error("read result", e))?;
            if done {
                self.ended = true;
                continue;
            }
            let value = Reflect::get(&result, &"value".into()).map_err(|e| js_error("value", e))?;
            self.read_buf.extend(Uint8Array::new(&value).to_vec());
        }
    }
}

impl AsyncWrite for WasmWebTransportStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        std::task::ready!(self.poll_written(cx))?;
        let chunk: JsValue = Uint8Array::from(buf).into();
        let writer = self.writer.clone();
        self.writing = Some(Self::promise(&writer, "write", &[&chunk])?);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_written(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.poll_written(cx))?;
        if self.closing.is_none() {
            let writer = self.writer.clone();
            self.closing = Some(Self::promise(&writer, "close", &[])?);
        }
        let closing = self.closing.as_mut().expect("set above");
        let settled = std::task::ready!(closing.as_mut().poll(cx));
        Poll::Ready(settled.map(|_| ()).map_err(|e| js_error("close", e)))
    }
}

/// Dial the server known as `endpoint`: its WebTransport route raced against its WebSocket when
/// `routes` name one and the page has WebTransport (`route_race`), the WebSocket alone otherwise.
pub(crate) async fn connect_web(
    routes: Option<citadel_io::WebTransportRoutes>,
    endpoint: &citadel_io::WebSocketEndpoint,
) -> io::Result<super::wasm_stream::WasmStream> {
    use super::wasm_stream::{WasmStream, WasmWebSocketStream};
    let websocket = || async {
        WasmWebSocketStream::connect(endpoint.as_str())
            .await
            .map(WasmStream::WebSocket)
    };
    let route = routes
        .as_ref()
        .filter(|_| WasmWebTransportStream::supported())
        .and_then(|routes| Some((routes.route_for(endpoint)?, routes.head_start())));
    let Some((route, head_start)) = route else {
        return websocket().await;
    };
    let webtransport = async {
        WasmWebTransportStream::connect(route.as_str())
            .await
            .map(WasmStream::WebTransport)
    };
    let (stream, taken) = super::route_race::race(webtransport, websocket, head_start).await?;
    log::debug!(target: "citadel", "C2S to {endpoint} over {taken:?}");
    Ok(stream)
}
