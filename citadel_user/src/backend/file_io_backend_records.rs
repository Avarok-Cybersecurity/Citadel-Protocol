//! An account's record moved whole between two agents on one device (citadel-internal-service
//! docs/AGENT-HANDOVER.md): the file's bytes as stored, never re-encoded, so both agents see the
//! same record and a digest of it means the same thing on each.

use super::FileIOBackend;
use crate::backend::BackendConnection;
use crate::client_account::ClientNetworkAccount;
use crate::misc::AccountError;
use crate::serialization::SyncIO;
use citadel_crypt::ratchets::Ratchet;

impl<R: Ratchet, Fcm: Ratchet> FileIOBackend<R, Fcm> {
    pub(super) async fn stored_record(&self, cid: u64) -> Result<Option<Vec<u8>>, AccountError> {
        let Some(cnac) = self.memory_backend.get_cnac_by_cid(cid).await? else {
            return Ok(None);
        };
        if !self.disk_is_current(cid) {
            return Err(AccountError::msg(format!(
                "account {cid}'s file is behind its last change, so it cannot be handed over yet"
            )));
        }
        let path = self.generate_cnac_local_save_path(cid, cnac.is_personal());
        self.file_io
            .read_file(&path.to_string_lossy())
            .await
            .map(Some)
    }

    pub(super) async fn adopt_record(&self, record: Vec<u8>) -> Result<u64, AccountError> {
        let cnac = ClientNetworkAccount::<R, Fcm>::deserialize_from_vector(&record)?;
        let cid = cnac.get_cid();
        // A write under way finishes first, and one that waits finds this account, not the one
        // it replaces.
        let _turn = self.write_order.turn(cid).await;
        let path = self.generate_cnac_local_save_path(cid, cnac.is_personal());
        self.file_io
            .write_file(&path.to_string_lossy(), &record)
            .await?;
        let _was_stale = self.stale_on_disk.write().remove(&cid);
        self.memory_backend.save_cnac(&cnac).await?;
        Ok(cid)
    }
}
