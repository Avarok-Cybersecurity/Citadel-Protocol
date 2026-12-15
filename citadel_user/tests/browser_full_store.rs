//! A browser with no room left: the stores say so, keep nothing of the file that did not fit, and
//! take one that does.
//!
//! The driver (`browser/run.mjs`) gives Chromium eight megabytes in all (`QUOTA_BYTES`), and the
//! browser enforces them. WebKit cannot be told, so there the calls each store writes with are
//! made to fail as a full browser fails them.

#![cfg(all(target_family = "wasm", feature = "browser-storage"))]

#[path = "common/receiving_node.rs"]
mod receiving_node;

use citadel_io::ErrorCode;
use citadel_types::proto::TransferType::FileTransfer;
use citadel_user::backend::BackendType;
use receiving_node::Node;
use wasm_bindgen::prelude::*;
use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_dedicated_worker);

/// What `ci/browser-store-test.sh` gives as `QUOTA_BYTES`.
const QUOTA: u64 = 8_000_000;

#[wasm_bindgen(inline_js = r#"
export const quota = () => navigator.storage.estimate().then((e) => e.quota);
const full = () => new DOMException('The quota has been exceeded.', 'QuotaExceededError');
const { write } = FileSystemWritableFileStream.prototype;
const { put } = IDBObjectStore.prototype;
export const refuse = (on) => {
  FileSystemWritableFileStream.prototype.write = on ? () => Promise.reject(full()) : write;
  IDBObjectStore.prototype.put = on ? () => { throw full(); } : put;
};
"#)]
extern "C" {
    #[wasm_bindgen(catch)]
    async fn quota() -> Result<JsValue, JsValue>;
    fn refuse(on: bool);
}

/// Megabytes that stay megabytes: IndexedDB compresses what it is given.
fn incompressible(megabytes: usize) -> Vec<Vec<u8>> {
    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    let mut group = || {
        let words = std::iter::repeat_with(|| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()
        });
        words.take(125_000).flatten().collect()
    };
    (0..megabytes).map(|_| group()).collect()
}

async fn says_so_and_keeps_nothing(backend: BackendType) {
    let node = Node::over(backend.clone()).await;
    let enforced = quota().await.unwrap().as_f64() == Some(QUOTA as f64);
    let io = backend.file_store().unwrap().io;
    let left = io.available_bytes().await.unwrap().unwrap();
    assert!(!enforced || left < QUOTA, "{left} bytes offered");

    refuse(!enforced);
    let too_big = incompressible((QUOTA / 1_000_000) as usize + 1);
    let refused = node
        .receive(FileTransfer, "a.bin", &too_big, too_big.len())
        .await;
    // Before anything is asserted: the other case shares this worker.
    refuse(false);
    let err = refused.unwrap_err();
    let full = ErrorCode::BackendStorageFull;
    assert_eq!(err.code(), full, "enforced: {enforced}: {err}");
    assert_eq!(node.received_names().await, Vec::<String>::new());

    // Its part went with it, so there is the room there was.
    let fits = incompressible(1);
    let path = node.receive(FileTransfer, "a.bin", &fits, 1).await.unwrap();
    assert!(node.file(&path).await.unwrap() == fits.concat());
    let home = backend.file_store().unwrap().home;
    io.remove_dir_all(&format!("{home}/transfers"))
        .await
        .unwrap();
}

#[wasm_bindgen_test]
async fn a_full_opfs_says_so_and_keeps_nothing() {
    says_so_and_keeps_nothing(BackendType::opfs("full")).await;
}

#[wasm_bindgen_test]
async fn a_full_indexed_db_says_so_and_keeps_nothing() {
    says_so_and_keeps_nothing(BackendType::indexed_db("full")).await;
}
