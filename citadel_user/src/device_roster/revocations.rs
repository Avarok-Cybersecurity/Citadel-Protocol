//! The account's published revocation list: verified under the identity key it names, which the
//! first publish pins, and never replaced by a list that is not newer.

use super::DeviceRoster;
use crate::device_cert::{DeviceId, RevocationList};
use crate::misc::AccountError;
use citadel_crypt::ratchets::Ratchet;
use citadel_io::{error, ErrorCode};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PublishedRevocations {
    pub identity_key: Vec<u8>,
    pub list: RevocationList,
}

fn refused(why: String) -> AccountError {
    error!(ErrorCode::DeviceRevocationsRefused, why)
}

impl<R: Ratchet> DeviceRoster<R> {
    /// Keeps `list` if it verifies under `identity_key`, that key is the one pinned (or none is
    /// yet), and it is newer than the list kept. A list equal to the kept one is accepted and
    /// changes nothing. Every revoked device's bundle and pending grant is removed; returns the
    /// devices removed.
    pub fn publish(
        &mut self,
        identity_key: Vec<u8>,
        list: RevocationList,
    ) -> Result<Vec<DeviceId>, AccountError> {
        list.verify(&identity_key)
            .map_err(|err| refused(err.to_string()))?;
        if let Some(kept) = &self.revocations {
            if kept.identity_key != identity_key {
                return Err(refused(
                    "signed by an identity other than the account's".into(),
                ));
            }
            if kept.list == list {
                return Ok(Vec::new());
            }
            if list.epoch <= kept.list.epoch {
                return Err(refused("not newer than the list already published".into()));
            }
        }
        self.pending
            .retain(|pending| !list.revokes(&pending.device_id));
        let mut removed = Vec::new();
        if let Some(devices) = self.devices.as_mut() {
            devices.retain(|device| {
                let revoked = list.revokes(&device.view.device_id);
                if revoked {
                    removed.push(device.view.device_id);
                }
                !revoked
            });
        }
        self.revocations = Some(PublishedRevocations { identity_key, list });
        Ok(removed)
    }
}
