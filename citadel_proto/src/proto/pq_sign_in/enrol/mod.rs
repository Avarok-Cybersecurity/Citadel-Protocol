//! The enrolment lane: a new device holding a grant from one of the account's signed-in devices
//! (`citadel_user::device_roster`) runs register STAGE0 and STAGE1 for the account's CID, then
//! sends `ENROL_START` in place of STAGE2. The server checks the grant and the device key's
//! signature over the exchange's channel binding, adds the exchange's ratchet as the device's
//! bundle beside every other device's, and answers `ENROL_DONE`. Nothing else of the account
//! changes: no other device's bundle and no session is touched.
//!
//! Messages: `citadel_user::auth::pq::messages::{EnrolStart, EnrolDone}`. Packets:
//! `recover_packet.rs`, which carries both new-device lanes.

pub(crate) mod client;
pub(crate) mod server;

use crate::proto::node_request::DeviceEnrolment;
use citadel_user::account_signing_key::AccountSigningKey;
use citadel_user::device_roster::DeviceSignIn;

/// Client: kept in the register state, beside a registration's own.
#[derive(Default)]
pub(crate) struct EnrolState {
    /// What to enrol with, until `ENROL_START` is sent.
    pub ask: Option<DeviceEnrolment>,
    /// From `ENROL_START` until `ENROL_DONE`: the account's name, this device's sign-in key, and
    /// the certified key it signs P2P with.
    pub joining: Option<(String, DeviceSignIn, AccountSigningKey)>,
}

impl EnrolState {
    pub fn in_progress(&self) -> bool {
        self.ask.is_some() || self.joining.is_some()
    }
}
