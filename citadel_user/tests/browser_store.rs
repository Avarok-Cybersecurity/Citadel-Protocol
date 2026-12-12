//! The browser account stores, in a dedicated Worker as the in-page agent runs them.
//!
//! Run in a browser (they need OPFS and IndexedDB, which Node has not):
//! `cargo test -p citadel_user --target wasm32-unknown-unknown --no-default-features
//!  --features browser-storage --test browser_store --no-run`, then the artifact under a
//! wasm-bindgen test runner that serves it to Chromium or WebKit.

#![cfg(all(target_family = "wasm", feature = "browser-storage"))]

#[path = "common/file_store_conformance.rs"]
mod file_store_conformance;
#[path = "../../citadel_sdk/tests/common_wasm/uncaught.rs"]
mod uncaught;

use citadel_crypt::ratchets::stacked::StackedRatchet;
use citadel_user::account_manager::AccountManager;
use citadel_user::backend::browser::{IdbFileIO, OpfsFileIO};
use citadel_user::backend::file_io::{discard_interrupted_writes, FileIO};
use citadel_user::backend::BackendType;
use uncaught::Uncaught;
use wasm_bindgen::prelude::*;
use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_dedicated_worker);

/// A store no earlier run wrote: each test owns a fresh one.
fn fresh(kind: &str) -> String {
    format!("{kind}-{}", uuid::Uuid::new_v4())
}

async fn manager(backend: BackendType) -> AccountManager<StackedRatchet, StackedRatchet> {
    AccountManager::new(backend, None, None, None)
        .await
        .unwrap()
}

/// What a client keeps through the account backend's byte map (its resume token among it),
/// stored by one run and read by the next, as a reload does.
async fn kept_across_runs(backend: BackendType) -> Option<Vec<u8>> {
    {
        let first = manager(backend.clone()).await;
        let pers = first.get_persistence_handler();
        let _ = pers
            .store_byte_map_value(0, 0, "client_session_resume", "token", vec![7; 32])
            .await
            .unwrap();
    }
    let second = manager(backend).await;
    second
        .get_persistence_handler()
        .get_byte_map_value(0, 0, "client_session_resume", "token")
        .await
        .unwrap()
}

#[wasm_bindgen_test]
async fn opfs_keeps_the_byte_map_across_runs() {
    let kept = kept_across_runs(BackendType::opfs(fresh("opfs"))).await;
    assert_eq!(kept, Some(vec![7; 32]));
}

#[wasm_bindgen_test]
async fn indexeddb_keeps_the_byte_map_across_runs() {
    let kept = kept_across_runs(BackendType::indexed_db(fresh("idb"))).await;
    assert_eq!(kept, Some(vec![7; 32]));
}

/// The control the two above are measured against: memory forgets.
#[wasm_bindgen_test]
async fn memory_forgets_across_runs() {
    assert_eq!(kept_across_runs(BackendType::InMemory).await, None);
}

mod opfs {
    use super::*;
    conformance!([wasm_bindgen_test](OpfsFileIO::new(), fresh("opfs-files")));
}

mod indexed_db {
    use super::*;
    conformance!([wasm_bindgen_test](
        IdbFileIO::new(fresh("idb-files")),
        "root".to_string()
    ));
}

#[wasm_bindgen(inline_js = r#"
export const records = (name) => new Promise((resolve, reject) => {
  const opening = indexedDB.open(name);
  opening.onerror = () => reject(opening.error);
  opening.onsuccess = () => {
    const db = opening.result;
    const count = db.transaction('files').objectStore('files').count();
    count.onsuccess = () => { db.close(); resolve(count.result); };
  };
});
"#)]
extern "C" {
    #[wasm_bindgen(catch)]
    async fn records(name: &str) -> Result<JsValue, JsValue>;
}

/// A streamed file is many records, which no listing shows: none outlives its file.
#[wasm_bindgen_test]
async fn indexeddb_keeps_no_chunk_of_a_file_that_is_gone() {
    let name = fresh("idb-chunks");
    let io = IdbFileIO::new(name.clone());
    let count = || async { records(&name).await.unwrap().as_f64().unwrap() };
    let data = vec![1; 3 * 1024 * 1024];
    let stream = |path: &'static str| {
        let (io, data) = (&io, &data);
        async move {
            let mut writer = io.create_streaming_writer(path).await.unwrap();
            writer.write_chunk(data).await.unwrap();
            writer
        }
    };
    stream("dir/a").await.finish().await.unwrap();
    assert_eq!(count().await, 4.0, "a manifest and three chunks");
    stream("dir/a").await.finish().await.unwrap();
    assert_eq!(count().await, 4.0, "the file replaced by another");
    io.write_file("dir/a", b"small").await.unwrap();
    assert_eq!(count().await, 1.0, "the file replaced by a small one");
    stream("dir/b").await.abort().await.unwrap();
    assert_eq!(count().await, 1.0, "a stream given up");
    drop(stream("dir/c").await);
    discard_interrupted_writes(&io, "dir").await.unwrap();
    assert_eq!(count().await, 1.0, "a stream cut short");
    stream("dir/d").await.finish().await.unwrap();
    io.remove_dir_all("dir").await.unwrap();
    assert_eq!(count().await, 0.0, "the directory removed");
}

/// Every `delete` fails as the browser's own do when the disk does: once as a request, and again
/// for each request still waiting in the transaction that failure aborts.
const DELETES_FAIL: &str = r#"(() => {
    const original = IDBObjectStore.prototype.delete;
    IDBObjectStore.prototype.delete = function () { return this.add(new Uint8Array(), "root/s"); };
    return () => { IDBObjectStore.prototype.delete = original; };
})()"#;

#[wasm_bindgen_test]
async fn an_indexeddb_transaction_whose_requests_all_fail_is_one_error() {
    let uncaught = Uncaught::watch();
    let io = IdbFileIO::new(fresh("idb-fails"));
    io.write_file("root/s", b"kept").await.unwrap();
    let restore: js_sys::Function = js_sys::eval(DELETES_FAIL).unwrap().into();
    let removed = io.remove_dir_all("root").await;
    let _ = restore.call0(&wasm_bindgen::JsValue::NULL).unwrap();
    let err = removed.expect_err("both deletes failed").to_string();
    assert!(!err.contains("undefined"), "the cause is lost: {err}");
    uncaught
        .assert_none("a transaction of failed requests")
        .await;
    assert_eq!(io.read_file("root/s").await.unwrap(), b"kept");
}
