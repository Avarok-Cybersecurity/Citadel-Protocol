//! Device changes, in an authenticated session signed in to the whole account. No step-up: the
//! session's own sign-in is the proof, so a device that signed in as a device can manage devices.

use crate::device_cert::{DeviceId, RevocationList};
use crate::device_roster::{DeviceEnrolmentGrant, EnrolledDevice, EnrolmentRequest};
use serde::{Deserialize, Serialize};

/// C→S.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum DeviceRequest {
    /// A one-time grant for a new device. `issuer` names the asking device, and is used only
    /// while the account has one bundle: that bundle becomes this device.
    IssueEnrolment {
        request: EnrolmentRequest,
        issuer: (DeviceId, String),
    },
    List,
    /// The account's revocation list, signed by its identity key.
    PublishRevocations {
        identity_key: Vec<u8>,
        list: RevocationList,
    },
}

/// S→C.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum DeviceReply {
    Enrolment(Box<DeviceEnrolmentGrant>),
    Devices(Vec<EnrolledDevice>),
    /// The enrolled devices the list removed.
    RevocationsPublished {
        removed: Vec<DeviceId>,
    },
    /// The error's stable code and its message (`NetworkError::from_wire`).
    Refused {
        code: u16,
        message: String,
    },
}
