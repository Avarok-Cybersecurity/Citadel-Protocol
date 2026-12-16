//! The enrolling device's side: `ENROL_START` once STAGE1 has given it a ratchet, and its account
//! entry, holding that ratchet as its bundle, once the server says the device is enrolled.

use super::super::packets;
use super::super::recover::client::{hold_bundle, kind};
use crate::error::NetworkError;
use crate::prelude::Ticket;
use crate::proto::misc::platform_ops::PlatformOps;
use crate::proto::node_result::EnrolOkay;
use crate::proto::packet::packet_flags::cmd::aux::do_register::ENROL_START;
use crate::proto::packet_processor::includes::*;
use crate::proto::sealable::Sealable;
use citadel_crypt::ratchets::Ratchet;
use citadel_io::{error, ErrorCode};
use citadel_user::auth::pq::channel_binding;
use citadel_user::auth::pq::messages::{EnrolDone, EnrolStart};
use citadel_user::device_roster::DeviceSignIn;

/// Client, once STAGE1 has given it the ratchet: the `ENROL_START` to send in place of STAGE2,
/// when this session enrols.
#[allow(clippy::too_many_arguments)]
pub(crate) fn begin<R: Ratchet, T: PlatformOps>(
    session: &CitadelSession<R, T>,
    ratchet: &R,
    stage1_payload: &[u8],
    algorithm: u8,
    timestamp: i64,
    security_level: SecurityLevel,
    ticket: Ticket,
) -> Result<Option<Sealable>, NetworkError> {
    let mut state = inner_mut_state!(session.state_container);
    let pq = &mut state.register_state.pq;
    let Some(ask) = pq.enrol.ask.take() else {
        return Ok(None);
    };
    let sent_stage0 = pq
        .recover
        .sent_stage0
        .take()
        .ok_or_else(|| NetworkError::msg("The enrolment's STAGE0 was not kept"))?;
    let binding = channel_binding(&sent_stage0, stage1_payload);
    let device = DeviceSignIn::generate(ask.device_id);
    let sign_in_ek = device.encapsulation_key()?;
    let device_key = ask.device_key.public_key();
    let grant_id = ask.grant.grant_id;
    let cid = ratchet.get_cid();
    let body = EnrolStart::signed_body(
        cid,
        &binding,
        &grant_id,
        &ask.device_id,
        &device_key,
        &sign_in_ek,
    );
    let start = EnrolStart {
        username: ask.username.clone(),
        grant_id,
        secret: ask.grant.secret,
        device_id: ask.device_id,
        device_key,
        sign_in_ek,
        signature: ask.device_key.sign(&body),
    };
    let kind = kind(ENROL_START, algorithm);
    let packet = packets::craft(ratchet, kind, &start, timestamp, security_level, ticket)?;
    pq.enrol.joining = Some((ask.username, device, ask.device_key));
    Ok(Some(packet))
}

/// Client: the server added this exchange's ratchet as this device's bundle; this device keeps
/// it as its account entry and reports its sign-in key.
pub(crate) async fn on_done<R: Ratchet, T: PlatformOps>(
    session: &CitadelSession<R, T>,
    ratchet: R,
    payload: &[u8],
    remote_addr: SocketAddr,
) -> Result<u64, NetworkError> {
    let done: EnrolDone = packets::read(payload)?;
    let cid = ratchet.get_cid();
    if done.cid != cid {
        return Err(error!(
            ErrorCode::PqSignInMalformed,
            "an enrolment in another account"
        ));
    }
    let (username, device, device_key) = inner_mut_state!(session.state_container)
        .register_state
        .pq
        .enrol
        .joining
        .take()
        .ok_or_else(|| NetworkError::msg("ENROL_DONE without an enrolment in flight"))?;
    let signing_key = Some(device_key);
    hold_bundle(
        session,
        ratchet,
        username,
        done.full_name,
        remote_addr,
        signing_key,
    )
    .await?;
    session
        .send_to_kernel(NodeResult::EnrolOkay(EnrolOkay {
            ticket: session.kernel_ticket.get(),
            cid,
            device,
        }))
        .map_err(|err| NetworkError::msg(err.to_string()))?;
    Ok(cid)
}
