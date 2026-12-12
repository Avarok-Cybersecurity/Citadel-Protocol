//! The name a received file is kept under: the sender's, or that with a number when the name is
//! taken. A file is never replaced by one that happens to be called the same.

use crate::backend::file_io::FileIO;
use crate::file_names::numbered_file_name;
use crate::misc::AccountError;
use parking_lot::Mutex;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The names of files still arriving. They are not in the store until they are whole, so the
/// store alone does not say that their names are taken.
#[derive(Default)]
pub(crate) struct ReceivedNames {
    arriving: Arc<Mutex<HashSet<String>>>,
}

/// A name held for one file, until this is dropped: by then the file is there, or never will be.
pub(crate) struct HeldName {
    pub(crate) path: PathBuf,
    key: String,
    arriving: Arc<Mutex<HashSet<String>>>,
}

impl Drop for HeldName {
    fn drop(&mut self) {
        let _was_held = self.arriving.lock().remove(&self.key);
    }
}

impl ReceivedNames {
    /// Holds `name` in `dir` of `store`, or the first numbered form of it that is free. A name is
    /// held before the store is asked for it, so two files cannot both be told that it is free.
    pub(crate) async fn hold(
        &self,
        store: &dyn FileIO,
        dir: &Path,
        name: &str,
    ) -> Result<HeldName, AccountError> {
        let mut number = 0;
        loop {
            let path = dir.join(numbered_file_name(name, number));
            if let Some(held) = self.try_hold(path) {
                if !store.exists(&held.path.to_string_lossy()).await? {
                    return Ok(held);
                }
            }
            number += 1;
        }
    }

    fn try_hold(&self, path: PathBuf) -> Option<HeldName> {
        // Names that differ in case alone are one name on some disks.
        let key = path.to_string_lossy().to_lowercase();
        self.arriving.lock().insert(key.clone()).then(|| HeldName {
            path,
            key,
            arriving: self.arriving.clone(),
        })
    }
}
