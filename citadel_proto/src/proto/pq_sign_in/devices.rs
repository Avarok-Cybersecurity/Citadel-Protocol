//! Server: the device changes of a session signed in to the whole account (see
//! `citadel_user::device_roster`). Each is applied to the account as stored, under the account
//! manager's record lock, and saved.

use crate::error::NetworkError;
use crate::proto::misc::platform_ops::PlatformOps;
use crate::proto::node_result::{DevicesRevoked, NodeResult};
use crate::proto::session::CitadelSession;
use citadel_crypt::ratchets::Ratchet;
use citadel_io::{error, ErrorCode};
use citadel_types::auth::SessionScope;
use citadel_user::auth::pq::messages::{DeviceReply, DeviceRequest};
use citadel_user::device_roster::admits_device_sign_in;
use citadel_user::misc::now_ms;

pub(crate) async fn on_request<R: Ratchet, T: PlatformOps>(
    session: &CitadelSession<R, T>,
    cid: u64,
    request: DeviceRequest,
) -> DeviceReply {
    match handle(session, cid, request).await {
        Ok(reply) => reply,
        Err(err) => {
            log::warn!(target: "citadel", "Refusing account {cid}'s device change: {err}");
            DeviceReply::Refused {
                code: err.code_u16(),
                message: err.into_string(),
            }
        }
    }
}

async fn handle<R: Ratchet, T: PlatformOps>(
    session: &CitadelSession<R, T>,
    cid: u64,
    request: DeviceRequest,
) -> Result<DeviceReply, NetworkError> {
    let scope = inner_state!(session.state_container).connect_state.pq.scope;
    if scope != SessionScope::Full {
        return Err(error!(ErrorCode::DeviceOpNeedsFullSession));
    }
    let manager = &session.account_manager;
    match request {
        DeviceRequest::List => {
            manager
                .update_devices(cid, |cnac| Ok(DeviceReply::Devices(cnac.devices().list())))
                .await
        }
        DeviceRequest::IssueEnrolment { request, issuer } => {
            let grant = manager
                .update_devices(cid, |cnac| {
                    admits_device_sign_in(cnac.auth_store().pq_record())?;
                    let current = cnac.get_static_auxiliary_ratchet();
                    cnac.devices_mut().issue(current, issuer, request, now_ms())
                })
                .await?;
            log::info!(target: "citadel", "Account {cid} issued a device enrolment grant");
            Ok(DeviceReply::Enrolment(Box::new(grant)))
        }
        DeviceRequest::PublishRevocations { identity_key, list } => {
            let epoch = list.epoch;
            let removed = manager
                .update_devices(cid, |cnac| cnac.devices_mut().publish(identity_key, list))
                .await?;
            log::info!(target: "citadel", "Account {cid} published revocation list {epoch}; {} device(s) removed", removed.len());
            if !removed.is_empty() {
                // Exactly the revoked devices' sessions end; the account's others stay.
                let _ = session.session_manager.end_devices(
                    cid,
                    crate::proto::session_end_devices::DevicesToEnd::These(&removed),
                );
                let event = NodeResult::DevicesRevoked(DevicesRevoked {
                    cid,
                    devices: removed.clone(),
                });
                if session.kernel_tx.unbounded_send(event).is_err() {
                    log::warn!(target: "citadel", "Server app gone before account {cid}'s revoked devices could be reported");
                }
            }
            Ok(DeviceReply::RevocationsPublished { removed })
        }
        DeviceRequest::WithdrawSelf => {
            // The device is the one this session was admitted as, never one the request names.
            let device = session
                .session_key()
                .ok_or_else(|| error!(ErrorCode::DeviceWithdrawRefused))?
                .device;
            manager
                .update_devices(cid, |cnac| cnac.devices_mut().withdraw(&device))
                .await?;
            log::info!(target: "citadel", "Account {cid}'s device withdrew itself");
            Ok(DeviceReply::Withdrawn { device })
        }
    }
}
