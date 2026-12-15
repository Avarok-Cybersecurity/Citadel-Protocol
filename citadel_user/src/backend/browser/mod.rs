//! The account backend's file stores in a browser, in a window or a dedicated Worker:
//! [`OpfsFileIO`] where the Origin Private File System is writable, [`IdbFileIO`] where it is
//! not. The caller chooses ([`BackendType::Opfs`](super::BackendType::Opfs) or
//! [`BackendType::IndexedDb`](super::BackendType::IndexedDb)); neither is a default.

pub(crate) mod commit;
#[cfg(all(feature = "browser-storage", target_family = "wasm"))]
mod idb;
#[cfg(all(feature = "browser-storage", target_family = "wasm"))]
mod idb_db;
#[cfg(all(feature = "browser-storage", target_family = "wasm"))]
mod idb_manifest;
#[cfg(all(feature = "idb-chunks", target_family = "wasm"))]
mod idb_slot;
#[cfg(all(feature = "browser-storage", target_family = "wasm"))]
mod js;
#[cfg(all(feature = "browser-storage", target_family = "wasm"))]
mod opfs;
#[cfg(all(feature = "browser-storage", target_family = "wasm"))]
mod opfs_dir;
#[cfg(all(feature = "opfs-sync", target_family = "wasm"))]
mod opfs_slot;
#[cfg(all(feature = "browser-storage", target_family = "wasm"))]
mod opfs_stream;
pub(crate) mod paths;

#[cfg(all(feature = "browser-storage", target_family = "wasm"))]
pub use idb::IdbFileIO;
#[cfg(all(feature = "browser-storage", target_family = "wasm"))]
pub use opfs::OpfsFileIO;
