//! The browser account stores, in a dedicated Worker as the in-page agent runs them.
//!
//! Run in a browser (they need OPFS and IndexedDB, which Node has not):
//! `cargo test -p citadel_user --target wasm32-unknown-unknown --no-default-features
//!  --features browser-storage --test browser_store --no-run`, then the artifact under a
//! wasm-bindgen test runner that serves it to Chromium or WebKit.

#![cfg(all(target_family = "wasm", feature = "browser-storage"))]

#[path = "../../citadel_sdk/tests/common_wasm/uncaught.rs"]
mod uncaught;

use citadel_crypt::ratchets::stacked::StackedRatchet;
use citadel_user::account_manager::AccountManager;
use citadel_user::backend::browser::{IdbFileIO, OpfsFileIO};
use citadel_user::backend::file_io::FileIO;
use citadel_user::backend::BackendType;
use uncaught::Uncaught;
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

async fn files_behave(io: &dyn FileIO, root: &str) {
    io.create_dir_all(&format!("{root}/a/b")).await.unwrap();
    io.write_file(&format!("{root}/a/b/1.hca"), b"one")
        .await
        .unwrap();
    io.write_file(&format!("{root}/a/2.hca"), b"two")
        .await
        .unwrap();
    io.write_file(&format!("{root}/a/2.hca"), b"two!")
        .await
        .unwrap();
    assert_eq!(
        io.read_file(&format!("{root}/a/2.hca")).await.unwrap(),
        b"two!"
    );

    let mut listed: Vec<(String, bool, Option<String>)> = io
        .read_dir(&format!("{root}/a"))
        .await
        .unwrap()
        .into_iter()
        .map(|e| (e.path, e.is_file, e.extension))
        .collect();
    listed.sort();
    assert_eq!(
        listed,
        vec![
            (format!("{root}/a/2.hca"), true, Some("hca".into())),
            (format!("{root}/a/b"), false, None),
        ]
    );

    let mut stream = io
        .create_streaming_writer(&format!("{root}/s"))
        .await
        .unwrap();
    stream.write_chunk(b"ab").await.unwrap();
    stream.write_chunk(b"cd").await.unwrap();
    stream.finish().await.unwrap();
    assert_eq!(io.read_file(&format!("{root}/s")).await.unwrap(), b"abcd");

    io.remove_file(&format!("{root}/a/2.hca")).await.unwrap();
    assert!(io.read_file(&format!("{root}/a/2.hca")).await.is_err());
    io.remove_dir_all(&format!("{root}/a")).await.unwrap();
    assert!(io.read_file(&format!("{root}/a/b/1.hca")).await.is_err());
    assert_eq!(io.read_file(&format!("{root}/s")).await.unwrap(), b"abcd");
}

#[wasm_bindgen_test]
async fn opfs_files_behave_as_the_filesystem_does() {
    files_behave(&OpfsFileIO::new(), &fresh("opfs-files")).await;
}

#[wasm_bindgen_test]
async fn indexeddb_files_behave_as_the_filesystem_does() {
    files_behave(&IdbFileIO::new(fresh("idb-files")), "root").await;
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
