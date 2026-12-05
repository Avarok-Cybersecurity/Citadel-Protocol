//! Enrolling this device in an account, with a grant one of the account's signed-in devices
//! obtained for it (`DeviceManagementExt::issue_device_enrolment`) and sealed to it over the
//! pairing channel (`device_pairing`). The device gets its own bundle beside every other
//! device's, and signs in with the key it is handed, with no password and no phrase:
//!
//! ```no_run
//! # use citadel_sdk::prelude::*;
//! # async fn f(remote: NodeRemote<StackedRatchet>, enrolment: DeviceEnrolment) -> Result<(), NetworkError> {
//! let enrolled = remote
//!     .enrol_device(
//!         "example.com:25000",
//!         enrolment,
//!         default_session_security_settings(),
//!         None,
//!         CertVerification::Required,
//!     )
//!     .await?;
//! // Keep `enrolled.device` secret (`DeviceSignIn::to_bytes`); it is how this device signs in.
//! let conn = remote
//!     .connect_with_defaults(
//!         AuthenticationRequest::sign_in(enrolled.cid, SignInFactors::device(enrolled.device)),
//!         CertVerification::Required,
//!     )
//!     .await?;
//! # Ok(()) }
//! ```

use crate::prelude::*;
use citadel_user::device_roster::DeviceSignIn;
use futures::StreamExt;

/// What an enrolment gives: the account, and this device's sign-in key.
#[derive(Debug, Clone)]
pub struct EnrolSuccess {
    pub cid: u64,
    pub device: DeviceSignIn,
}

#[async_trait]
pub trait DeviceEnrolmentExt<R: Ratchet>: Remote<R> {
    /// Enrols this device at the server at `addr`. Any grant that is unknown, spent, expired,
    /// forged or for another device or key is refused alike (`DeviceEnrolmentRefused`); an
    /// account whose policy needs more than possession refuses devices
    /// (`DeviceSignInNeedsMoreFactors`).
    async fn enrol_device<T: std::net::ToSocketAddrs + Send>(
        &self,
        addr: T,
        enrolment: DeviceEnrolment,
        security_settings: SessionSecuritySettings,
        server_password: Option<PreSharedKey>,
        cert_verification: CertVerification,
    ) -> Result<EnrolSuccess, NetworkError> {
        let remote_addr = addr.to_socket_addrs()?.next().ok_or(citadel_io::error!(
            citadel_io::ErrorCode::RemoteInvalidSocketAddr
        ))?;
        let request = EnrolDevice {
            remote_addr,
            endpoint: None,
            static_security_settings: security_settings,
            session_password: server_password.unwrap_or_default(),
            cert_verification,
            enrolment,
        };
        await_enrolment(self, request).await
    }

    /// As [`enrol_device`](Self::enrol_device), at a server reached by a WebSocket URL; the
    /// account entry remembers the URL, as a registration's does.
    async fn enrol_device_at_endpoint(
        &self,
        endpoint: citadel_io::WebSocketEndpoint,
        enrolment: DeviceEnrolment,
        security_settings: SessionSecuritySettings,
        server_password: Option<PreSharedKey>,
        cert_verification: CertVerification,
    ) -> Result<EnrolSuccess, NetworkError> {
        let request = EnrolDevice {
            remote_addr: endpoint.recorded_addr().await?,
            endpoint: Some(endpoint),
            static_security_settings: security_settings,
            session_password: server_password.unwrap_or_default(),
            cert_verification,
            enrolment,
        };
        await_enrolment(self, request).await
    }
}

impl<R: Ratchet, T: Remote<R>> DeviceEnrolmentExt<R> for T {}

async fn await_enrolment<R: Ratchet, Rem: Remote<R>>(
    remote: &Rem,
    request: EnrolDevice,
) -> Result<EnrolSuccess, NetworkError> {
    let request = NodeRequest::EnrolDevice(request);
    let mut subscription = remote.send_callback_subscription(request).await?;
    while let Some(status) = subscription.next().await {
        match status.into_result()? {
            NodeResult::EnrolOkay(EnrolOkay { cid, device, .. }) => {
                return Ok(EnrolSuccess { cid, device })
            }
            NodeResult::Disconnect(err) => {
                return Err(citadel_io::error!(
                    citadel_io::ErrorCode::RemoteDisconnected,
                    err.message
                ));
            }
            evt => {
                log::warn!(target: "citadel", "Invalid NodeResult for an enrolment: {evt:?}");
            }
        }
    }
    Err(citadel_io::error!(
        citadel_io::ErrorCode::RemoteKernelStreamDied,
        "enrol"
    ))
}
