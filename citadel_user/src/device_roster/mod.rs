//! The server's record of an account's devices.
//!
//! An account starts with one bundle: the static auxiliary ratchet in its session crypto, which
//! every device of the account shared. The first enrolment turns that bundle into device #1 and
//! from then on each device has its own (`devices` is `Some`), so a SYN is checked against each
//! enrolled device's bundle and never again against the session crypto's. A recovery puts the
//! account back to one bundle.
//!
//! A signed-in device admits a new one with a grant ([`DeviceRoster::issue`]): the server keeps
//! only the SHA3-256 of the grant's secret, bound to the new device's id and the digest of its
//! ML-DSA key, for ten minutes, and forgets it the first time it is presented, valid or not.

mod grant;
mod revocations;
mod sign_in;
mod slot;
mod withdraw;

pub use grant::{
    device_key_digest, DeviceEnrolmentGrant, EnrolmentClaim, EnrolmentRequest, PendingEnrolment,
};
pub use revocations::PublishedRevocations;
pub use sign_in::DeviceSignIn;
pub(crate) use slot::RosterSlot;

use crate::auth::pq::kem::EncapsulationKey;
use crate::auth::pq::record::PqAuthRecord;
use crate::device_cert::{DeviceId, FIRST_DEVICE};
use crate::misc::AccountError;
use citadel_crypt::ratchets::Ratchet;
use citadel_io::{error, ErrorCode};
use citadel_types::auth::SignInPolicy;
use serde::{Deserialize, Serialize};

/// The most devices, enrolled and pending, one account may have.
pub const MAX_DEVICES: usize = 16;

/// Whether an account may have a device that signs in by possession alone: only a post-quantum
/// account whose policy asks for one factor. One that asks for its password and a security key
/// would be weakened by a device standing in for both.
pub fn admits_device_sign_in(record: Option<&PqAuthRecord>) -> Result<(), AccountError> {
    match record.map(|record| record.policy) {
        Some(SignInPolicy::Password | SignInPolicy::KeyOnly) => Ok(()),
        Some(SignInPolicy::PasswordAndKey) => Err(error!(ErrorCode::DeviceSignInNeedsMoreFactors)),
        None => Err(error!(
            ErrorCode::PqSignInUnavailable,
            "the account has no post-quantum record"
        )),
    }
}

/// One enrolled device, as `ListDevices` reports it.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EnrolledDevice {
    pub device_id: DeviceId,
    pub label: String,
    pub enrolled_at_ms: u64,
    pub last_seen_ms: Option<u64>,
}

/// One device's bundle and what it signs in with.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(bound = "")]
pub struct EnrolledBundle<R: Ratchet> {
    pub view: EnrolledDevice,
    /// The ML-KEM key a device signs in with, in place of the account's factors. `None` for the
    /// account's first device, which signs in with the account's factors.
    pub sign_in_ek: Option<EncapsulationKey>,
    pub static_aux: R,
}

/// An account's devices, pending enrolments and published revocations.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(bound = "")]
pub struct DeviceRoster<R: Ratchet> {
    /// `None`: the account's one bundle is its session crypto's.
    devices: Option<Vec<EnrolledBundle<R>>>,
    pending: Vec<PendingEnrolment>,
    revocations: Option<PublishedRevocations>,
}

impl<R: Ratchet> Default for DeviceRoster<R> {
    fn default() -> Self {
        Self {
            devices: None,
            pending: Vec::new(),
            revocations: None,
        }
    }
}

impl<R: Ratchet> DeviceRoster<R> {
    /// The bundles a SYN may be sealed under, with the device each belongs to; `None` while the
    /// account still has one bundle.
    pub fn syn_candidates(&self) -> Option<Vec<(DeviceId, R)>> {
        self.devices.as_ref().map(|devices| {
            devices
                .iter()
                .map(|device| (device.view.device_id, device.static_aux.clone()))
                .collect()
        })
    }

    pub fn device(&self, device_id: &DeviceId) -> Option<&EnrolledBundle<R>> {
        self.devices
            .as_ref()?
            .iter()
            .find(|device| device.view.device_id == *device_id)
    }

    pub fn list(&self) -> Vec<EnrolledDevice> {
        self.devices
            .iter()
            .flatten()
            .map(|device| device.view.clone())
            .collect()
    }

    pub fn revocations(&self) -> Option<&PublishedRevocations> {
        self.revocations.as_ref()
    }

    /// Records that `device_id` signed in at `now_ms`.
    pub fn seen(&mut self, device_id: &DeviceId, now_ms: u64) {
        let device = self
            .devices
            .iter_mut()
            .flatten()
            .find(|device| device.view.device_id == *device_id);
        if let Some(device) = device {
            device.view.last_seen_ms = Some(now_ms);
        }
    }

    /// A grant for `request`, issued by a session holding `current`, the bundle it signed in
    /// with. While the account has one bundle, that bundle becomes device #1, named `issuer`,
    /// which must then be [`FIRST_DEVICE`].
    pub fn issue(
        &mut self,
        current: R,
        issuer: (DeviceId, String),
        request: EnrolmentRequest,
        now_ms: u64,
    ) -> Result<DeviceEnrolmentGrant, AccountError> {
        self.pending.retain(|pending| pending.live(now_ms));
        let known = |id: &DeviceId| {
            self.device(id).is_some()
                || self.pending.iter().any(|pending| pending.device_id == *id)
                || self.is_revoked(id)
        };
        if known(&request.device_id)
            || request.device_id == issuer.0
            || request.device_id == FIRST_DEVICE
        {
            return Err(error!(ErrorCode::DeviceEnrolmentRefused));
        }
        // The issuing session was admitted as `FIRST_DEVICE` while the account had one bundle,
        // and a live session's name cannot change under it.
        if self.devices.is_none() && issuer.0 != FIRST_DEVICE {
            return Err(error!(ErrorCode::DeviceEnrolmentRefused));
        }
        let first = self.devices.is_none() as usize;
        let held = self.devices.iter().flatten().count() + self.pending.len() + first;
        if held >= MAX_DEVICES {
            return Err(error!(ErrorCode::DeviceRosterFull, MAX_DEVICES));
        }
        if self.devices.is_none() {
            let (device_id, label) = issuer;
            self.devices = Some(vec![EnrolledBundle {
                view: EnrolledDevice {
                    device_id,
                    label,
                    enrolled_at_ms: now_ms,
                    last_seen_ms: Some(now_ms),
                },
                sign_in_ek: None,
                static_aux: current,
            }]);
        }
        let (pending, grant) = PendingEnrolment::draw(request, now_ms);
        self.pending.push(pending);
        Ok(grant)
    }

    /// Adds the device `claim` names, with `static_aux` as its bundle, if its grant is live and
    /// matches. The grant is spent whether or not it does.
    pub fn enrol(
        &mut self,
        claim: &EnrolmentClaim,
        sign_in_ek: EncapsulationKey,
        static_aux: R,
        now_ms: u64,
    ) -> Result<EnrolledDevice, AccountError> {
        let refused = || error!(ErrorCode::DeviceEnrolmentRefused);
        let at = self
            .pending
            .iter()
            .position(|pending| pending.grant_id == claim.grant_id)
            .ok_or_else(refused)?;
        let pending = self.pending.swap_remove(at);
        if !pending.admits(claim, now_ms) || self.is_revoked(&pending.device_id) {
            return Err(refused());
        }
        let devices = self.devices.as_mut().ok_or_else(refused)?;
        let view = EnrolledDevice {
            device_id: pending.device_id,
            label: pending.label,
            enrolled_at_ms: now_ms,
            last_seen_ms: None,
        };
        devices.push(EnrolledBundle {
            view: view.clone(),
            sign_in_ek: Some(sign_in_ek),
            static_aux,
        });
        Ok(view)
    }

    /// Back to one bundle: what a recovery does. Published revocations stay.
    pub fn clear_devices(&mut self) {
        self.devices = None;
        self.pending.clear();
    }

    fn is_revoked(&self, device_id: &DeviceId) -> bool {
        self.revocations
            .as_ref()
            .is_some_and(|published| published.list.revokes(device_id))
    }
}

#[cfg(test)]
pub(crate) mod tests;
#[cfg(test)]
mod tests_first_device;
#[cfg(test)]
mod tests_withdraw;
