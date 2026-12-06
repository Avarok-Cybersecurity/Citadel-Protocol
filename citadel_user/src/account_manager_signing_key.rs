//! The account manager's side of the account's P2P signing key (`account_signing_key.rs`):
//! reading it, and drawing and saving one, once, for an account registered before it existed.

use super::AccountManager;
use crate::account_signing_key::AccountSigningKey;
use crate::account_signing_key_slot::report;
use crate::misc::AccountError;
use citadel_crypt::ratchets::Ratchet;

impl<R: Ratchet, Fcm: Ratchet> AccountManager<R, Fcm> {
    /// Account `cid`'s P2P signing key, on this client. An account registered before the key
    /// existed gets one now, saved with the account before it is returned, so the key a peer
    /// pins is the one the next load reads. `None` when this node holds no such account, or holds
    /// it as a server (a server never holds a client's key).
    pub async fn p2p_signing_key(
        &self,
        cid: u64,
    ) -> Result<Option<AccountSigningKey>, AccountError> {
        let _guard = self.signing_key_lock.lock().await;
        let Some(cnac) = self.persistence_handler.get_cnac_by_cid(cid).await? else {
            return Ok(None);
        };
        let Some((key, drawn)) = cnac.p2p_signing_key_or_draw() else {
            return Ok(None);
        };
        if let Some((level, line)) = report(cid, &drawn) {
            log::log!(target: "citadel", level, "{line}");
            self.persistence_handler.save_cnac(&cnac).await?;
        }
        Ok(Some(key))
    }

    /// Makes `key` account `cid`'s P2P signing key on this client and saves the account: what a
    /// primary-device handover does with the identity it receives. Peers that pinned the old key
    /// see a changed key unless the new one is the identity they pinned (or certifies this
    /// device). Fails when this node holds no such account, or holds it as a server.
    pub async fn replace_p2p_signing_key(
        &self,
        cid: u64,
        key: AccountSigningKey,
    ) -> Result<(), AccountError> {
        let _guard = self.signing_key_lock.lock().await;
        let cnac = self
            .persistence_handler
            .get_cnac_by_cid(cid)
            .await?
            .ok_or_else(|| AccountError::account_client_non_exists(cid))?;
        cnac.set_p2p_signing_key(key)?;
        self.persistence_handler.save_cnac(&cnac).await
    }
}
