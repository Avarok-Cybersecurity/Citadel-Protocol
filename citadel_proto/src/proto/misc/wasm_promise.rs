//! Awaiting a JS `Promise` from Rust, and freeing a callback the browser may still hold.

use wasm_bindgen::JsValue;
use wasm_bindgen_futures::JsFuture;

/// What `promise` settles to: its value, or the value it was rejected with.
///
/// Dropping this before then is safe. The promise settles all the same and calls back, so its
/// callbacks belong to it and not to this future.
pub(crate) async fn settle(promise: js_sys::Promise) -> Result<JsValue, JsValue> {
    JsFuture::from(promise).await
}

/// Runs the wrapped `detach` when dropped. Declared after a `Closure` given to a browser object, it
/// takes the closure back before it is freed, even when the future holding both is dropped early.
pub(crate) struct DetachOnDrop<F: Fn()>(pub F);

impl<F: Fn()> Drop for DetachOnDrop<F> {
    fn drop(&mut self) {
        (self.0)()
    }
}
