//! The server hands each peer the newest revocation list it holds for the other's identity: a
//! relayed key-exchange stage carries the sender's published list (`DeviceManagementExt::
//! publish_revocations`) in place of the one the sender attached, when that one is older or
//! missing. The list verifies on its own under the identity key, and the stage's signature does
//! not cover it, so a peer learns a revocation even from the revoked device's own key exchange.

use crate::proto::misc::platform_ops::PlatformOps;
use crate::proto::peer::kex_auth::KexAuth;
use crate::proto::session::CitadelSession;
use citadel_crypt::ratchets::Ratchet;
use citadel_user::device_roster::PublishedRevocations;

/// The list `cid`'s account published, if any.
pub(crate) async fn published<R: Ratchet, T: PlatformOps>(
    session: &CitadelSession<R, T>,
    cid: u64,
) -> Option<PublishedRevocations> {
    match session.account_manager.get_client_by_cid(cid).await {
        Ok(cnac) => cnac?.devices().revocations().cloned(),
        Err(err) => {
            log::warn!(target: "citadel", "Relaying {cid}'s key exchange without its published revocations: {err}");
            None
        }
    }
}

/// `auth` with `published` in place of its list, when `published` is the same identity's and
/// newer.
pub(crate) fn attach(
    auth: Option<KexAuth>,
    published: Option<&PublishedRevocations>,
) -> Option<KexAuth> {
    let mut auth = auth?;
    if let Some(published) = published.filter(|p| p.identity_key == auth.identity_key) {
        let newer = auth
            .revocations
            .as_ref()
            .is_none_or(|sent| published.list.epoch > sent.epoch);
        if newer {
            auth.revocations = Some(published.list.clone());
        }
    }
    Some(auth)
}

#[cfg(test)]
mod tests {
    //! Controls: replace whenever a list is published (drop `newer`) → the sender's newer list is
    //! overwritten; drop the identity filter → a stranger's list rides along.
    use super::*;
    use citadel_user::account_signing_key::AccountSigningKey;
    use citadel_user::device_cert::RevocationList;

    fn identity() -> AccountSigningKey {
        AccountSigningKey::from_seed([1; 32])
    }

    fn list(epoch: u64) -> RevocationList {
        RevocationList::issue(&identity(), epoch, vec![[epoch as u8; 16]]).unwrap()
    }

    fn auth(sent: Option<u64>) -> Option<KexAuth> {
        Some(KexAuth {
            identity_key: identity().public_key(),
            signature: vec![7],
            device: None,
            revocations: sent.map(list),
        })
    }

    fn published(identity_key: Vec<u8>, epoch: u64) -> PublishedRevocations {
        PublishedRevocations {
            identity_key,
            list: list(epoch),
        }
    }

    fn epoch_after(sent: Option<u64>, held: &PublishedRevocations) -> Option<u64> {
        attach(auth(sent), Some(held))?.revocations.map(|l| l.epoch)
    }

    #[test]
    fn the_newer_list_rides_and_only_the_same_identitys() {
        let held = published(identity().public_key(), 3);
        assert_eq!(epoch_after(None, &held), Some(3));
        assert_eq!(epoch_after(Some(2), &held), Some(3));
        assert_eq!(epoch_after(Some(5), &held), Some(5));
        let stranger = published(AccountSigningKey::from_seed([9; 32]).public_key(), 9);
        assert_eq!(epoch_after(Some(2), &stranger), Some(2));
        assert!(attach(None, Some(&held)).is_none());
        assert_eq!(attach(auth(Some(2)), None), auth(Some(2)));
    }
}
