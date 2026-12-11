//! The one place a backend's files are opened. Everything a node keeps as files goes through the
//! store this returns: its accounts, the objects it receives, and what an application stages to
//! send. Files are stored as they are; sealing them at rest would be a [`FileIO`] wrapped here.

use super::BackendType;
use crate::backend::file_io::FileIO;
use std::sync::Arc;

/// Where, under the directory of received files, the copies of objects fetched from their holders
/// are kept: a cache, which an application may clear when nothing is reading it.
pub const PULLED_SUBDIR: &str = "pulled";

/// The files of one backend.
#[derive(Clone)]
pub struct FileStore {
    /// The directory of the store that everything in it is under.
    pub home: String,
    /// How the files are read and written.
    pub io: Arc<dyn FileIO>,
}

impl BackendType {
    /// The store this backend keeps its files in, or `None` for one that keeps none.
    pub fn file_store(&self) -> Option<FileStore> {
        match self {
            #[cfg(all(feature = "filesystem", not(target_family = "wasm")))]
            BackendType::Filesystem(dir) => Some(FileStore {
                home: dir.clone(),
                io: Arc::new(super::std_file_io::StdFileIO),
            }),
            #[cfg(all(feature = "browser-storage", target_family = "wasm"))]
            BackendType::Opfs(dir) => Some(FileStore {
                home: dir.clone(),
                io: Arc::new(super::browser::OpfsFileIO::new()),
            }),
            // The database is the store; the directories are key prefixes in it.
            #[cfg(all(feature = "browser-storage", target_family = "wasm"))]
            BackendType::IndexedDb(name) => Some(FileStore {
                home: "citadel".to_string(),
                io: Arc::new(super::browser::IdbFileIO::new(name.clone())),
            }),
            _ => None,
        }
    }
}
