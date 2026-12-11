//! Objects received into the standard filesystem. The browser's stores run the same cases
//! (`browser_received_objects.rs`).

#![cfg(all(feature = "filesystem", not(target_family = "wasm")))]

#[path = "common/held_objects.rs"]
mod held_objects;
#[path = "common/received_names.rs"]
mod received_names;
#[path = "common/received_objects.rs"]
mod received_objects;
#[path = "common/receiving_node.rs"]
mod receiving_node;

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

#[tokio::test]
async fn a_second_file_of_a_name_is_kept_beside_the_first() {
    received_names::a_second_file_of_a_name_is_kept_beside_the_first(backend()).await;
}

#[tokio::test]
async fn files_arriving_together_do_not_share_a_name() {
    received_names::files_arriving_together_do_not_share_a_name(backend()).await;
}

#[tokio::test]
async fn a_file_sent_again_after_it_broke_off_has_its_own_name() {
    received_names::a_file_sent_again_after_it_broke_off_has_its_own_name(backend()).await;
}

#[tokio::test]
async fn a_fetched_copy_replaces_the_last_copy_only() {
    received_names::a_fetched_copy_replaces_the_last_copy_only(backend()).await;
}

#[tokio::test]
async fn a_file_put_there_meanwhile_is_not_overwritten() {
    received_names::a_file_put_there_meanwhile_is_not_overwritten(backend()).await;
}

#[tokio::test]
async fn held_objects_are_listed_with_their_records() {
    held_objects::held_objects_are_listed_with_their_records(backend()).await;
}

#[tokio::test]
async fn a_held_object_is_removed_alone() {
    held_objects::a_held_object_is_removed_alone(backend()).await;
}
