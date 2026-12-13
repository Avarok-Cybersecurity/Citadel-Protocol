//! A device leaving the account on its own: its bundle is removed and nothing is published. Used by
//! a device whose key never outlives one window (a consent pop-up's), so there is nothing a
//! revocation would have to outlast. The caller names the device only through the session it
//! signed in with (`citadel_proto::proto::pq_sign_in::devices`), never by asking.

use super::DeviceRoster;
use crate::device_cert::DeviceId;
use crate::misc::AccountError;
use citadel_crypt::ratchets::Ratchet;
use citadel_io::{error, ErrorCode};

impl<R: Ratchet> DeviceRoster<R> {
    /// Removes `device_id`'s bundle. Refused for the account's
    /// first device, for any device that signs in with the account's factors rather than its own
    /// key, and for a device not enrolled. Publishes no revocation: the id may enrol again.
    pub fn withdraw(&mut self, device_id: &DeviceId) -> Result<(), AccountError> {
        let refused = || error!(ErrorCode::DeviceWithdrawRefused);
        let devices = self.devices.as_mut().ok_or_else(refused)?;
        let at = devices
            .iter()
            .position(|device| device.view.device_id == *device_id)
            .ok_or_else(refused)?;
        // Device #1 (`FIRST_DEVICE`) is among them: it signs in with the account's factors.
        if devices[at].sign_in_ek.is_none() {
            return Err(refused());
        }
        let _ = devices.remove(at);
        Ok(())
    }
}
