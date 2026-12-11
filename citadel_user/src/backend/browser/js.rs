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

/// Whether `err` is the browser's exception called `name`.
pub(crate) fn is_named(err: &JsValue, name: &str) -> bool {
    js_sys::Reflect::get(err, &JsValue::from_str("name"))
        .ok()
        .and_then(|found| found.as_string())
        .is_some_and(|found| found == name)
}

/// `op` on `path` failed with the browser's `err`.
pub(crate) fn fail(op: &str, path: &str, err: JsValue) -> AccountError {
    if is_named(&err, "QuotaExceededError") {
        return citadel_io::error!(citadel_io::ErrorCode::BackendStorageFull, path.to_string());
    }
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

/// How many more bytes this origin may store, where the browser says (an estimate: it keeps its
/// own overhead, and lowers the quota as the disk fills).
pub(crate) async fn available_bytes() -> Result<Option<u64>, JsValue> {
    let storage = storage_manager()?;
    if js_sys::Reflect::get(&storage, &JsValue::from_str("estimate"))?.is_undefined() {
        return Ok(None);
    }
    let estimate = promise(storage.estimate()?).await?;
    let number = |name: &str| -> Result<Option<f64>, JsValue> {
        js_sys::Reflect::get(&estimate, &JsValue::from_str(name)).map(|value| value.as_f64())
    };
    Ok(match (number("quota")?, number("usage")?) {
        (Some(quota), Some(usage)) => Some((quota - usage).max(0.0) as u64),
        _ => None,
    })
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

/// Resolves when `tx` commits; rejects when it aborts. A request's success is not yet a commit: only
/// this says the write is in the database.
///
/// Only `abort` is listened to for failure. Every failure ends in exactly one, with the cause in the
/// transaction's `error` (a full store is found out only at the commit), while `error` reaches a
/// transaction once per failed request: the second would call a callback already spent.
pub(crate) async fn committed(tx: &IdbTransaction) -> Result<(), JsValue> {
    let settled = js_sys::Promise::new(&mut |resolve, reject| {
        let on_complete = Closure::once_into_js(move |_: web_sys::Event| {
            let _ = resolve.call0(&JsValue::NULL);
        });
        let aborted = tx.clone();
        let on_abort = Closure::once_into_js(move |_: web_sys::Event| {
            let err = aborted.error().map(JsValue::from);
            let fallback = JsValue::from_str("the transaction was aborted");
            let _ = reject.call1(&JsValue::NULL, &err.unwrap_or(fallback));
        });
        tx.set_oncomplete(Some(on_complete.unchecked_ref()));
        tx.set_onabort(Some(on_abort.unchecked_ref()));
    });
    promise(settled).await.map(|_| ())
}
