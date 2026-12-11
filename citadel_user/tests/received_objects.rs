//! Objects received into the standard filesystem. The browser's stores run the same cases
//! (`browser_store.rs`).

#![cfg(all(feature = "filesystem", not(target_family = "wasm")))]

#[path = "common/received_objects.rs"]
mod received_objects;

use citadel_io::tokio;
use citadel_user::backend::BackendType;

fn backend() -> BackendType {
    let home = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("received-objects-{}", uuid::Uuid::new_v4()));
    BackendType::filesystem(home.to_string_lossy())
}

#[tokio::test]
async fn a_file_is_stored_whole() {
    received_objects::a_file_is_stored_whole(backend()).await;
}

#[tokio::test]
async fn a_transfer_that_ends_early_stores_nothing() {
    received_objects::a_transfer_that_ends_early_stores_nothing(backend()).await;
}

#[tokio::test]
async fn a_hostile_name_is_made_safe_or_refused() {
    received_objects::a_hostile_name_is_made_safe_or_refused(backend()).await;
}

#[tokio::test]
async fn a_stored_object_is_cut_as_it_arrived() {
    received_objects::a_stored_object_is_cut_as_it_arrived(backend()).await;
}
