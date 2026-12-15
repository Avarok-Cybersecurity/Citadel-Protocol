//! How the file backend writes an account: into its record store, a record at a time, or, for an
//! account this start keeps on its whole-account file (a migration that did not verify), as that
//! whole file.

use super::FileIOBackend;
use crate::client_account::ClientNetworkAccount;
use crate::misc::AccountError;
use citadel_crypt::ratchets::Ratchet;

impl<R: Ratchet, Fcm: Ratchet> FileIOBackend<R, Fcm> {
    /// Where `cid`'s files are, less their extension: `<accounts dir><cid>`.
    pub(super) fn account_stem(&self, cid: u64, is_personal: bool) -> String {
        let path = self.generate_cnac_local_save_path(cid, is_personal);
        path.with_extension("").to_string_lossy().into_owned()
    }

    /// Whether `cid`'s stored copy is known to match memory.
    pub(super) fn disk_is_current(&self, cid: u64) -> bool {
        !self.kv.is_stale(cid)
    }

    /// `cnac` as it is now, stored. The caller holds the account's turn.
    pub(super) async fn write_in_turn(
        &self,
        cnac: &ClientNetworkAccount<R, Fcm>,
    ) -> Result<(), AccountError> {
        let (cid, is_personal) = (cnac.get_cid(), cnac.is_personal());
        if !self.kv.is_legacy(cid) {
            return self
                .kv
                .save(&self.account_stem(cid, is_personal), cnac)
                .await;
        }
        let path = self.generate_cnac_local_save_path(cid, is_personal);
        let written = match cnac.generate_proper_bytes() {
            Ok(bytes) => {
                self.file_io
                    .write_file(&path.to_string_lossy(), &bytes)
                    .await
            }
            Err(err) => Err(err),
        };
        self.kv.set_stale(cid, written.is_err());
        written
    }

    /// The byte-map entries `sub_keys` of `(peer_cid, key)` (all of them for `None`) of
    /// `session_cid`, stored as memory holds them now: in the account's turn, so the last write
    /// stores the last change.
    pub(super) async fn save_entries(
        &self,
        session_cid: u64,
        peer_cid: u64,
        key: &str,
        sub_keys: Option<&[String]>,
    ) -> Result<(), AccountError> {
        let _turn = self.write_order.turn(session_cid).await;
        let cnac = self
            .memory_backend
            .clients
            .read()
            .get(&session_cid)
            .cloned()
            .ok_or(AccountError::account_client_non_exists(session_cid))?;
        if self.kv.is_legacy(session_cid) {
            return self.write_in_turn(&cnac).await;
        }
        let stem = self.account_stem(session_cid, cnac.is_personal());
        self.kv
            .save_entries(&stem, &cnac, (peer_cid, key), sub_keys)
            .await
    }

    /// Removes `cid`'s record store and, if one is still kept, its whole-account file.
    pub(super) async fn remove_account_files(
        &self,
        cid: u64,
        is_personal: bool,
    ) -> Result<(), AccountError> {
        self.kv
            .delete(cid, &self.account_stem(cid, is_personal))
            .await?;
        let whole = self.generate_cnac_local_save_path(cid, is_personal);
        let whole = whole.to_string_lossy();
        if self.file_io.exists(&whole).await? {
            self.file_io.remove_file(&whole).await?;
        }
        Ok(())
    }

    /// The accounts this start keeps on their whole-account files (their migration did not
    /// verify), and why: each is also reported at error level when it happens.
    pub fn accounts_kept_on_whole_files(&self) -> Vec<(u64, String)> {
        self.kv.kept_on_whole_file()
    }
}
