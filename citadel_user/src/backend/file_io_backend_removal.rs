//! The files that go with a deleted account.

use super::FileIOBackend;
use crate::backend::file_store::PULLED_SUBDIR;
use crate::misc::AccountError;
use citadel_crypt::ratchets::Ratchet;
use std::path::Path;

impl<R: Ratchet, Fcm: Ratchet> FileIOBackend<R, Fcm> {
    /// Removes every file stored under the account's own CID: at a server, what the account sent
    /// it; at a client, what its server sent.
    pub(super) async fn remove_files_of(&self, cid: u64) -> Result<(), AccountError> {
        let dirs = self.directory_store.as_ref().unwrap();
        let pulled = format!("{}{PULLED_SUBDIR}/", dirs.file_transfer_dir);
        for dir in [&dirs.virtual_dir, &dirs.file_transfer_dir, &pulled] {
            self.remove_dir_of(cid, dir).await?;
        }
        Ok(())
    }

    /// Removes what a deleted account of this device held for `peers`, and the copies it fetched
    /// from them. Objects are filed by whose they are, so those of a peer that another account
    /// here still has are kept: they may be that account's to give back. Files received stay
    /// too, as nothing here says which account received one; an application that recorded that
    /// removes them.
    pub(super) async fn remove_files_held_for(&self, peers: &[u64]) -> Result<(), AccountError> {
        let still_had = |peer: &u64| {
            let clients = self.memory_backend.clients.read();
            let mut own = clients.values().filter(|cnac| cnac.is_personal());
            own.any(|cnac| {
                let peers = cnac.get_hyperlan_peer_list();
                peers.is_some_and(|peers| peers.contains(peer))
            })
        };
        let dirs = self.directory_store.as_ref().unwrap();
        let pulled = format!("{}{PULLED_SUBDIR}/", dirs.file_transfer_dir);
        for peer in peers.iter().filter(|peer| !still_had(peer)) {
            self.remove_dir_of(*peer, &dirs.virtual_dir).await?;
            self.remove_dir_of(*peer, &pulled).await?;
        }
        Ok(())
    }

    /// Removes `cid`'s directory in `dir`, if it ever stored anything there.
    async fn remove_dir_of(&self, cid: u64, dir: &str) -> Result<(), AccountError> {
        if !self
            .file_io
            .exists(dir.trim_end_matches(['/', '\\']))
            .await?
        {
            return Ok(());
        }
        let name = cid.to_string();
        let owned = self.file_io.read_dir(dir).await?.into_iter().find(|entry| {
            !entry.is_file
                && Path::new(&entry.path).file_name() == Some(std::ffi::OsStr::new(&name))
        });
        match owned {
            Some(entry) => self.file_io.remove_dir_all(&entry.path).await,
            None => Ok(()),
        }
    }
}
