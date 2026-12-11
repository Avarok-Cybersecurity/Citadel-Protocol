//! Objects received into the browser's stores, in a dedicated Worker as the in-page agent runs
//! them: the cases of `received_objects.rs`. Run as `browser_store.rs` is.

#![cfg(all(target_family = "wasm", feature = "browser-storage"))]

#[path = "common/held_objects.rs"]
mod held_objects;
#[path = "common/received_names.rs"]
mod received_names;
#[path = "common/received_objects.rs"]
mod received_objects;
#[path = "common/receiving_node.rs"]
mod receiving_node;

use citadel_user::backend::BackendType;
use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_dedicated_worker);

fn opfs() -> BackendType {
    BackendType::opfs(format!("objects-{}", uuid::Uuid::new_v4()))
}

fn indexed_db() -> BackendType {
    BackendType::indexed_db(format!("objects-{}", uuid::Uuid::new_v4()))
}

macro_rules! over_both_stores {
    ($($suite:ident::$case:ident)*) => {
        mod in_opfs {
            use super::*;
            $(#[wasm_bindgen_test] async fn $case() { $suite::$case(opfs()).await; })*
        }
        mod in_indexed_db {
            use super::*;
            $(#[wasm_bindgen_test] async fn $case() { $suite::$case(indexed_db()).await; })*
        }
    };
}

over_both_stores!(
    received_objects::a_file_is_stored_whole
    received_objects::a_transfer_that_ends_early_stores_nothing
    received_objects::a_hostile_name_is_made_safe_or_refused
    received_objects::a_stored_object_is_cut_as_it_arrived
    received_names::a_second_file_of_a_name_is_kept_beside_the_first
    received_names::files_arriving_together_do_not_share_a_name
    received_names::a_file_sent_again_after_it_broke_off_has_its_own_name
    received_names::a_fetched_copy_replaces_the_last_copy_only
    received_names::a_file_put_there_meanwhile_is_not_overwritten
    held_objects::held_objects_are_listed_with_their_records
    held_objects::a_held_object_is_removed_alone
);
