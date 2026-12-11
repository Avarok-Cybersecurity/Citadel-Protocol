//! What reaches the page (or worker) uncaught: for the in-page agent, the end of its worker.

use std::time::Duration;
use wasm_bindgen::JsValue;

const INSTALL: &str = r#"(() => {
    const uncaught = [];
    globalThis.addEventListener("error", (e) => uncaught.push(`error: ${e.message}`));
    globalThis.addEventListener("unhandledrejection", (e) =>
        uncaught.push(`unhandledrejection: ${e.reason}`));
    return uncaught;
})()"#;

/// Long enough for the browser to deliver what it still owes a dropped connection.
const OWED: Duration = Duration::from_millis(1500);

/// Every error nothing caught since this was made.
pub struct Uncaught(js_sys::Array);

impl Uncaught {
    pub fn watch() -> Self {
        Self(js_sys::eval(INSTALL).expect("the watch installs").into())
    }

    pub async fn assert_none(&self, after: &str) {
        citadel_io::time::sleep(OWED).await;
        let seen: Vec<JsValue> = self.0.iter().collect();
        assert!(seen.is_empty(), "uncaught after {after}: {seen:?}");
    }
}
