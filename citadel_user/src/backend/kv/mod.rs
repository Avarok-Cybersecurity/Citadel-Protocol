//! Accounts as records in a store of their own (`citadel_kv`), so that changing one field or one
//! byte-map entry writes that record, not the whole account.
//!
//! The records are named by serde: a field is one record under its serde name, a struct holding a
//! keyed map is opened up the same way, and a keyed map (`#[serde(with = "keyed")]`, the byte
//! map) is one record per entry. Nothing here lists an account's fields.

pub(crate) mod keyed;
pub(crate) mod slot;
pub mod store_copy;

pub use slot::SlotFile;

/// The record stores themselves, for the file backend (so under its cfg).
macro_rules! for_the_file_backend {
    ($($item:item)*) => {
        $(#[cfg(any(feature = "filesystem", all(feature = "browser-storage", target_family = "wasm")))] $item)*
    };
}

for_the_file_backend! {
    mod account_store;
    mod accounts;
    mod accounts_removal;
    mod assemble;
    mod keys;
    mod migrate;
    mod records_de;
    mod records_ser;
    mod sensitive;
    mod store_slot;
    mod verify;
    pub(crate) use accounts::KvAccounts;
    #[cfg(test)]
    mod records_refusal_tests;
    #[cfg(test)]
    mod records_shapes_tests;
    #[cfg(test)]
    mod records_tests;
}
