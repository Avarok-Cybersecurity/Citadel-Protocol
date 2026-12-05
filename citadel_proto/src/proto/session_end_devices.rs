//! Ending some devices' sessions of an account while its other devices stay signed in: a
//! published revocation ends exactly the revoked devices' sessions, and a recovery every session
//! of the account (`docs/MULTI-DEVICE-SESSIONS.md` in the workspace).

use crate::proto::misc::platform_ops::PlatformOps;
use crate::proto::session_manager::CitadelSessionManager;
use crate::proto::session_map::{AdmissionTarget, SessionKey};
use citadel_crypt::ratchets::Ratchet;
use citadel_user::device_cert::DeviceId;

/// Which of an account's devices' sessions to end.
#[derive(Copy, Clone, Debug)]
pub(crate) enum DevicesToEnd<'a> {
    These(&'a [DeviceId]),
    Every,
}

impl DevicesToEnd<'_> {
    fn covers(&self, device: &DeviceId) -> bool {
        match self {
            Self::These(devices) => devices.contains(device),
            Self::Every => true,
        }
    }
}

impl<R: Ratchet, T: PlatformOps> CitadelSessionManager<R, T> {
    /// Stops and forgets the sessions of `cid` that `which` names, and returns their keys. A
    /// revoked device cannot come back on its resume token: its SYN no longer opens under any
    /// bundle of the roster. The account's other sessions are untouched.
    pub(crate) fn end_devices(&self, cid: u64, which: DevicesToEnd<'_>) -> Vec<SessionKey> {
        let ended = {
            let mut this = inner_mut!(self);
            let keys: Vec<SessionKey> = this
                .sessions
                .of_cid(cid)
                .map(|(key, _)| key)
                .filter(|key| which.covers(&key.device))
                .collect();
            keys.into_iter()
                .filter_map(|key| {
                    let session = this.stop_and_forget(AdmissionTarget::Device(key))?;
                    // Its teardown must not refresh the account's static ratchet under the
                    // sessions that stay, or under the bundle a recovery installs next.
                    session.do_static_hr_refresh_atexit.set(false);
                    Some((key, session))
                })
                .collect::<Vec<_>>()
        };
        ended
            .into_iter()
            .map(|(key, session)| {
                log::info!(target: "citadel", "Ending {key:?}'s session: its device's sign-in no longer holds");
                session.shutdown();
                key
            })
            .collect()
    }
}
