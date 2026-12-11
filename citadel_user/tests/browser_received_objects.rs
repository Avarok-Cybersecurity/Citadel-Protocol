//! Objects received into the browser's stores, in a dedicated Worker as the in-page agent runs
//! them: the cases of `received_objects.rs`, and a store with no room left. Run as
//! `browser_store.rs` is.

#![cfg(all(target_family = "wasm", feature = "browser-storage"))]

#[path = "common/received_objects.rs"]
mod received_objects;

use citadel_types::proto::TransferType;
use citadel_user::backend::BackendType;
use received_objects::{groups, Node};
use wasm_bindgen::prelude::*;
use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_dedicated_worker);

/// The browser's own refusal, at the calls each store writes with. A real full disk is the
/// end-to-end suite's, where the browser's quota can be set.
#[wasm_bindgen(inline_js = r#"
const full = () => new DOMException('The quota has been exceeded.', 'QuotaExceededError');
const write = FileSystemWritableFileStream.prototype.write;
export const fillOpfs = () => {
  FileSystemWritableFileStream.prototype.write = () => Promise.reject(full());
};
export const emptyOpfs = () => { FileSystemWritableFileStream.prototype.write = write; };
"#)]
extern "C" {
    #[wasm_bindgen(js_name = fillOpfs)]
    fn fill_opfs();
    #[wasm_bindgen(js_name = emptyOpfs)]
    fn empty_opfs();
}

fn opfs() -> BackendType {
    BackendType::opfs(format!("objects-{}", uuid::Uuid::new_v4()))
}

fn indexed_db() -> BackendType {
    BackendType::indexed_db(format!("objects-{}", uuid::Uuid::new_v4()))
}

macro_rules! over_both_stores {
    ($($case:ident)*) => {
        mod in_opfs {
            use super::*;
            $(#[wasm_bindgen_test] async fn $case() { received_objects::$case(opfs()).await; })*
        }
        mod in_indexed_db {
            use super::*;
            $(#[wasm_bindgen_test] async fn $case() { received_objects::$case(indexed_db()).await; })*
        }
    };
}

over_both_stores!(
    a_file_is_stored_whole
    a_transfer_that_ends_early_stores_nothing
    a_hostile_name_is_made_safe_or_refused
    a_stored_object_is_cut_as_it_arrived
);

/// A store with no room left says so, and keeps nothing of the file.
#[wasm_bindgen_test]
async fn a_full_opfs_says_so_and_keeps_nothing() {
    let node = Node::over(opfs()).await;
    fill_opfs();
    let received = node
        .receive(TransferType::FileTransfer, "a.bin", &groups(), 3)
        .await;
    // Before anything is asserted: the other cases share this worker.
    empty_opfs();
    let err = received.unwrap_err();
    assert_eq!(
        err.code(),
        citadel_io::ErrorCode::BackendStorageFull,
        "{err}"
    );
    assert_eq!(node.received_names().await, Vec::<String>::new());
}
