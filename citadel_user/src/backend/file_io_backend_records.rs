//! An account's record moved whole between two agents on one device (citadel-internal-service
//! docs/AGENT-HANDOVER.md): the account's bincode, as the whole-account files held it, made from
//! its stored records, so it changes only when the store does. Only when the store is known to
//! match memory. An adopted record is stored as its account decodes, which is not always the
//! bytes sent: decoding gives a ratchet a fresh nonce base, by design. The handover compares
//! what the adopting store then gives (`write` digests the stored record anew).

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
        // Taken in the account's turn, so no write is half-way between memory and the store.
        let _turn = self.write_order.turn(cid).await;
        if self.kv.is_legacy(cid) {
            let path = self.generate_cnac_local_save_path(cid, cnac.is_personal());
            return self
                .file_io
                .read_file(&path.to_string_lossy())
                .await
                .map(Some);
        }
        let stem = self.account_stem(cid, cnac.is_personal());
        self.kv.stored_bytes(&stem, &cnac).await.map(Some)
    }

    pub(super) async fn adopt_record(&self, record: Vec<u8>) -> Result<u64, AccountError> {
        let cnac = ClientNetworkAccount::<R, Fcm>::deserialize_from_vector(&record)?;
        let cid = cnac.get_cid();
        // A write under way finishes first, and one that waits finds this account, not the one
        // it replaces.
        let _turn = self.write_order.turn(cid).await;
        self.write_in_turn(&cnac).await?;
        self.memory_backend.save_cnac(&cnac).await?;
        Ok(cid)
    }
}
