//! An enrolled device's sign-in (`citadel_user::device_roster`): `AUTH_DEVICE_START` in place of
//! `AUTH_START`, answered with one encapsulation to the device's sign-in key. The SYN must have
//! been sealed under the bundle of the device the start names, so the device proves both of the
//! secrets it enrolled with, and nothing the account's other devices hold.

use super::answer::{already_started, answer};
use super::challenge::ceremony;
use super::connect::kind;
use super::packets;
use super::state::ServerPending;
use crate::error::NetworkError;
use crate::prelude::Ticket;
use crate::proto::misc::platform_ops::PlatformOps;
use crate::proto::packet::packet_flags::cmd::aux::do_connect::{AUTH_DEVICE_START, AUTH_START};
use crate::proto::packet_processor::includes::*;
use crate::proto::sealable::Sealable;
use citadel_crypt::ratchets::Ratchet;
use citadel_io::{error, ErrorCode};
use citadel_user::auth::pq::login_transcript;
use citadel_user::auth::pq::messages::{AuthChallenge, DeviceSignInStart, LoginStart};
use citadel_user::auth::pq::server::build_device_challenge;
use citadel_user::client_account::ClientNetworkAccount;
use citadel_user::device_roster::DeviceSignIn;

/// Client: the start to send, and its stage: a device's start when it signs in as one.
pub(super) fn craft_start<R: Ratchet>(
    ratchet: &R,
    start: &LoginStart,
    device: Option<&DeviceSignIn>,
    timestamp: i64,
    security_level: SecurityLevel,
    ticket: Ticket,
) -> Result<(u8, Sealable), NetworkError> {
    match device {
        Some(device) => {
            let start = DeviceSignInStart {
                login: start.clone(),
                device_id: device.device_id,
            };
            let kind = kind(AUTH_DEVICE_START);
            let packet = packets::craft(ratchet, kind, &start, timestamp, security_level, ticket)?;
            Ok((AUTH_DEVICE_START, packet))
        }
        None => {
            let kind = kind(AUTH_START);
            let packet = packets::craft(ratchet, kind, start, timestamp, security_level, ticket)?;
            Ok((AUTH_START, packet))
        }
    }
}

/// Server: answers `AUTH_DEVICE_START` with the device key's challenge.
pub(crate) async fn on_start<R: Ratchet, T: PlatformOps>(
    session: &CitadelSession<R, T>,
    cnac: &ClientNetworkAccount<R, R>,
    ratchet: &R,
    payload: &[u8],
    security_level: SecurityLevel,
    ticket: Ticket,
) -> Result<PrimaryProcessorResult, NetworkError> {
    if already_started(session) {
        return Ok(PrimaryProcessorResult::Void);
    }
    let now = session.time_tracker.get_global_time_ns();
    let issued = issue(session, cnac, ratchet.get_cid(), payload);
    answer(session, ratchet, issued, now, security_level, ticket)
}

fn issue<R: Ratchet, T: PlatformOps>(
    session: &CitadelSession<R, T>,
    cnac: &ClientNetworkAccount<R, R>,
    cid: u64,
    payload: &[u8],
) -> Result<(AuthChallenge, ServerPending), NetworkError> {
    let failed = || error!(ErrorCode::PqSignInFailed);
    let start: DeviceSignInStart = packets::read(payload)?;
    let sealed_under = inner_state!(session.state_container)
        .pre_connect_state
        .bundle
        .as_ref()
        .and_then(|(device, _)| *device);
    if sealed_under != Some(start.device_id) {
        return Err(failed());
    }
    let settings = session.account_manager.pq_settings().ok_or_else(failed)?;
    let sign_in_ek = cnac
        .devices()
        .device(&start.device_id)
        .and_then(|device| device.sign_in_ek.clone());
    let account = cnac.pq_account_state(&start.login.username);
    let (challenge, expected) =
        build_device_challenge(account.as_account_auth(), sign_in_ek.as_ref(), &start.login)?;
    let challenge = AuthChallenge {
        challenge,
        ceremony: ceremony(Some(settings)),
    };
    let transcript = login_transcript(cid, &start.login, &challenge);
    Ok((challenge, ServerPending::Factors(expected.bind(transcript))))
}
