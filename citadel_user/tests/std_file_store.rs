//! The standard filesystem as a file store. The browser's stores run the same cases
//! (`browser_store.rs`).

#![cfg(all(feature = "filesystem", not(target_family = "wasm")))]

#[path = "common/file_store_conformance.rs"]
mod file_store_conformance;

use citadel_io::tokio;
use citadel_user::backend::std_file_io::StdFileIO;

fn store() -> (StdFileIO, String) {
    let root = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("std-file-store-{}", uuid::Uuid::new_v4()));
    (StdFileIO, root.to_string_lossy().into_owned())
}

conformance!(
    [tokio::test]
    store()
);
