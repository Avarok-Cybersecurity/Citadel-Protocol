//! Removing account record stores: each closed first, then its files gone. Removed, not
//! compacted: a store under the compaction threshold keeps a deleted record's bytes otherwise.

use super::accounts::KvAccounts;
use crate::misc::AccountError;
use std::path::Path;

impl KvAccounts {
    /// Closes `cid`'s store, after the write under way on it, and removes every file in its
    /// directory named for it (`<cid>` or `<cid>.<anything>`): both slot files, a whole-account
    /// file still kept, and what a write cut short left beside them.
    pub(crate) async fn delete(&self, cid: u64, stem: &str) -> Result<(), AccountError> {
        let cell = self.cell(cid);
        let mut held = cell.lock().await;
        // Closed before its files go: a write after this finds the store removed (`open_in`),
        // and a browser cannot remove a file a sync access handle holds.
        *held = None;
        let _ = self.removed.lock().insert(cid);
        let _ = self.stale.lock().remove(&cid);
        let _ = self.legacy.write().remove(&cid);
        for path in self.files_named_for(stem).await? {
            self.io.remove_file(&path).await?;
        }
        Ok(())
    }

    /// Closes every store, each after the write under way on it, for a purge that removes them.
    pub(crate) async fn close_all(&self) {
        let cids: Vec<u64> = self.open_cids();
        for cid in cids {
            let cell = self.cell(cid);
            let mut held = cell.lock().await;
            *held = None;
            let _ = self.removed.lock().insert(cid);
        }
        self.stale.lock().clear();
        self.legacy.write().clear();
    }

    /// The files beside `stem` (`<dir><cid>`) named `<cid>` or `<cid>.<anything>`.
    async fn files_named_for(&self, stem: &str) -> Result<Vec<String>, AccountError> {
        let name = Path::new(stem)
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .ok_or_else(|| AccountError::msg(format!("{stem:?} names no account file")))?;
        let dir = &stem[..stem.len() - name.len()];
        let dotted = format!("{name}.");
        let entries = self.io.read_dir(dir).await?;
        Ok(entries
            .into_iter()
            .filter(|entry| entry.is_file)
            .filter(|entry| {
                let file = Path::new(&entry.path).file_name();
                let file = file.map(|file| file.to_string_lossy()).unwrap_or_default();
                file == name || file.starts_with(&dotted)
            })
            .map(|entry| entry.path)
            .collect())
    }
}
