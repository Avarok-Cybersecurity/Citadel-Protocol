//! The server's side of the enrolment lane: the device key's signature over this exchange, then
//! the grant, then the device's bundle added beside every other device's.

use super::super::packets;
use super::super::recover::client::kind;
use crate::error::NetworkError;
use crate::prelude::Ticket;
use crate::proto::misc::platform_ops::PlatformOps;
use crate::proto::packet::packet_flags::cmd::aux::do_register::ENROL_DONE;
use crate::proto::packet_processor::includes::*;
use crate::proto::sealable::Sealable;
use citadel_crypt::ratchets::Ratchet;
use citadel_io::{error, ErrorCode};
use citadel_user::auth::pq::messages::{EnrolDone, EnrolStart};
use citadel_user::device_cert::verify_device_signature;
use citadel_user::device_roster::admits_device_sign_in;
use citadel_user::misc::now_ms;

fn refused() -> NetworkError {
    error!(ErrorCode::DeviceEnrolmentRefused)
}

/// Server: checks `ENROL_START` and, when it holds, adds the device and answers `ENROL_DONE`.
/// Every refusal reads `DeviceEnrolmentRefused`, except an account whose policy refuses device
/// sign-in, which is told so.
pub(crate) async fn on_start<R: Ratchet, T: PlatformOps>(
    session: &CitadelSession<R, T>,
    ratchet: &R,
    payload: &[u8],
    algorithm: u8,
    security_level: SecurityLevel,
    ticket: Ticket,
) -> Result<Sealable, NetworkError> {
    let start: EnrolStart = packets::read(payload)?;
    let cid = ratchet.get_cid();
    let account_manager = &session.account_manager;
    let named = account_manager
        .get_persistence_handler()
        .get_cid_by_username(&start.username);
    let binding = inner_state!(session.state_container)
        .register_state
        .pq
        .recover
        .binding
        .ok_or_else(|| NetworkError::msg("The key exchange's binding was not kept"))?;
    let signed = verify_device_signature(
        &start.device_key,
        start.body(cid, &binding),
        &start.signature,
    );
    if named != cid || signed.is_err() {
        return Err(refused());
    }
    let claim = start.claim();
    let enrolled = account_manager
        .update_devices(cid, |cnac| {
            admits_device_sign_in(cnac.auth_store().pq_record())?;
            let mut roster = cnac.devices_mut();
            let device = roster.enrol(&claim, start.sign_in_ek, ratchet.clone(), now_ms())?;
            Ok((device, cnac.auth_store().full_name().to_string()))
        })
        .await;
    let (device, full_name) = enrolled.map_err(|err| match err.code {
        ErrorCode::DeviceSignInNeedsMoreFactors => err,
        _ => refused(),
    })?;
    log::info!(target: "citadel", "Account {cid} enrolled device {:02x?} ({})", &device.device_id[..4], device.label);
    let done = EnrolDone { cid, full_name };
    let now = session.time_tracker.get_global_time_ns();
    let kind = kind(ENROL_DONE, algorithm);
    packets::craft(ratchet, kind, &done, now, security_level, ticket)
}
