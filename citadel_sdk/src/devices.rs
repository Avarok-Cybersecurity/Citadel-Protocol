//! Managing an account's devices from a session signed in to the whole account: a one-time
//! enrolment grant for a new device, the enrolled devices, and the account's revocation list.
//! None asks for a step-up; a device that signed in as a device may use them.

use crate::prelude::*;
use crate::sign_in::exchange;
use citadel_io::{error, ErrorCode};
use citadel_user::auth::pq::messages::{DeviceReply, DeviceRequest, ManagementMessage};
use citadel_user::device_cert::{DeviceId, RevocationList};
use citadel_user::device_roster::{DeviceEnrolmentGrant, EnrolledDevice, EnrolmentRequest};

#[async_trait]
pub trait DeviceManagementExt {
    /// A grant the new device named in `request` enrols with, once, within ten minutes.
    /// `issuer` names this device: while the account has one bundle, that bundle becomes it.
    async fn issue_device_enrolment(
        &self,
        request: EnrolmentRequest,
        issuer: (DeviceId, String),
    ) -> Result<DeviceEnrolmentGrant, NetworkError>;

    async fn list_devices(&self) -> Result<Vec<EnrolledDevice>, NetworkError>;

    /// Publishes the account's revocation list, signed by `identity_key`. Returns the enrolled
    /// devices it removed. A list no newer than the one published is refused.
    async fn publish_revocations(
        &self,
        identity_key: Vec<u8>,
        list: RevocationList,
    ) -> Result<Vec<DeviceId>, NetworkError>;

    /// Removes the device this connection signed in as, and returns its id. Only a device that
    /// signed in with its own device key may: the account's first device is revoked instead. The
    /// session itself goes on until it ends; the device cannot sign in again.
    async fn withdraw_this_device(&self) -> Result<DeviceId, NetworkError>;
}

#[async_trait]
impl<R: Ratchet> DeviceManagementExt for CitadelClientServerConnection<R> {
    async fn issue_device_enrolment(
        &self,
        request: EnrolmentRequest,
        issuer: (DeviceId, String),
    ) -> Result<DeviceEnrolmentGrant, NetworkError> {
        match ask(self, DeviceRequest::IssueEnrolment { request, issuer }).await? {
            DeviceReply::Enrolment(grant) => Ok(*grant),
            _ => Err(unexpected()),
        }
    }

    async fn list_devices(&self) -> Result<Vec<EnrolledDevice>, NetworkError> {
        match ask(self, DeviceRequest::List).await? {
            DeviceReply::Devices(devices) => Ok(devices),
            _ => Err(unexpected()),
        }
    }

    async fn publish_revocations(
        &self,
        identity_key: Vec<u8>,
        list: RevocationList,
    ) -> Result<Vec<DeviceId>, NetworkError> {
        let request = DeviceRequest::PublishRevocations { identity_key, list };
        match ask(self, request).await? {
            DeviceReply::RevocationsPublished { removed } => Ok(removed),
            _ => Err(unexpected()),
        }
    }

    async fn withdraw_this_device(&self) -> Result<DeviceId, NetworkError> {
        match ask(self, DeviceRequest::WithdrawSelf).await? {
            DeviceReply::Withdrawn { device } => Ok(device),
            _ => Err(unexpected()),
        }
    }
}

fn unexpected() -> NetworkError {
    error!(ErrorCode::PqSignInMalformed, "an unexpected device reply")
}

async fn ask<R: Ratchet>(
    conn: &CitadelClientServerConnection<R>,
    request: DeviceRequest,
) -> Result<DeviceReply, NetworkError> {
    let message = ManagementMessage::Devices(request);
    match exchange(&conn.remote, conn.cid, message).await? {
        ManagementMessage::DevicesDone(DeviceReply::Refused { code, message }) => {
            Err(NetworkError::from_wire(code, message))
        }
        ManagementMessage::DevicesDone(reply) => Ok(reply),
        _ => Err(unexpected()),
    }
}
