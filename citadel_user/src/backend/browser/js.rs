//! What both browser stores need from the page's (or worker's) global scope.
//!
//! The stores run in a dedicated Worker (the in-page agent) as well as on a page, so nothing here
//! reaches for `window`: `navigator` and `indexedDB` are read off whichever global this is.

use crate::misc::AccountError;
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;
use web_sys::{IdbFactory, IdbRequest, IdbTransaction, StorageManager};

pub(crate) use citadel_io::wasm::single_threaded::single_threaded as local;

/// `op` on `path` failed with the browser's `err`.
pub(crate) fn fail(op: &str, path: &str, err: JsValue) -> AccountError {
    let detail = err
        .dyn_ref::<js_sys::Error>()
        .map(|e| String::from(e.message()))
        .or_else(|| err.as_string())
        .unwrap_or_else(|| format!("{err:?}"));
    AccountError::io(format!("browser store {op} {path}: {detail}"))
}

fn global_property(name: &str) -> Result<JsValue, JsValue> {
    let value = js_sys::Reflect::get(&js_sys::global(), &JsValue::from_str(name))?;
    match value.is_undefined() || value.is_null() {
        true => Err(JsValue::from_str(&format!(
            "this global scope has no {name}"
        ))),
        false => Ok(value),
    }
}

/// `navigator.storage` of this window or worker.
pub(crate) fn storage_manager() -> Result<StorageManager, JsValue> {
    let navigator = global_property("navigator")?;
    let storage = js_sys::Reflect::get(&navigator, &JsValue::from_str("storage"))?;
    storage
        .dyn_into::<StorageManager>()
        .map_err(|_| JsValue::from_str("this global scope has no navigator.storage"))
}

/// `indexedDB` of this window or worker.
pub(crate) fn idb_factory() -> Result<IdbFactory, JsValue> {
    global_property("indexedDB")?
        .dyn_into::<IdbFactory>()
        .map_err(|_| JsValue::from_str("indexedDB is not an IDBFactory"))
}

pub(crate) async fn promise(promise: js_sys::Promise) -> Result<JsValue, JsValue> {
    JsFuture::from(promise).await
}

/// The result of `request`, once it succeeds.
pub(crate) async fn request(request: &IdbRequest) -> Result<JsValue, JsValue> {
    let req = request.clone();
    let settled = js_sys::Promise::new(&mut |resolve, reject| {
        let ok = req.clone();
        let on_success = Closure::once_into_js(move |_: web_sys::Event| {
            let _ = resolve.call1(&JsValue::NULL, &ok.result().unwrap_or(JsValue::UNDEFINED));
        });
        let failed = req.clone();
        let on_error = Closure::once_into_js(move |_: web_sys::Event| {
            let err = failed.error().ok().flatten().map(JsValue::from);
            let _ = reject.call1(&JsValue::NULL, &err.unwrap_or(JsValue::UNDEFINED));
        });
        req.set_onsuccess(Some(on_success.unchecked_ref()));
        req.set_onerror(Some(on_error.unchecked_ref()));
    });
    promise(settled).await
}

/// Resolves when `tx` commits; rejects when it aborts or fails. A request's success is not yet a
/// commit: only this says the write is in the database.
pub(crate) async fn committed(tx: &IdbTransaction) -> Result<(), JsValue> {
    let settled = js_sys::Promise::new(&mut |resolve, reject| {
        let on_complete = Closure::once_into_js(move |_: web_sys::Event| {
            let _ = resolve.call0(&JsValue::NULL);
        });
        let failed = tx.clone();
        let reject_abort = reject.clone();
        let aborted = tx.clone();
        let on_error = Closure::once_into_js(move |_: web_sys::Event| {
            let err = failed.error().map(JsValue::from);
            let _ = reject.call1(&JsValue::NULL, &err.unwrap_or(JsValue::UNDEFINED));
        });
        let on_abort = Closure::once_into_js(move |_: web_sys::Event| {
            let err = aborted.error().map(JsValue::from);
            let fallback = JsValue::from_str("the transaction was aborted");
            let _ = reject_abort.call1(&JsValue::NULL, &err.unwrap_or(fallback));
        });
        tx.set_oncomplete(Some(on_complete.unchecked_ref()));
        tx.set_onerror(Some(on_error.unchecked_ref()));
        tx.set_onabort(Some(on_abort.unchecked_ref()));
    });
    promise(settled).await.map(|_| ())
}
