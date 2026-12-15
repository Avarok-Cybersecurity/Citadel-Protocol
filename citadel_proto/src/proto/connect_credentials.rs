//! A client's login credentials, hashed while the connection is dialled rather than before.
//!
//! A legacy (Argon2) login hashes the password client-side before the server sees it: about
//! 0.3 s of Argon2 on a desktop, more on a phone. The hash is not needed until the connect stage,
//! after the dial and the TLS handshake, so the two run together and the slower of them, not
//! their sum, is what the login waits for. What is sent, and when it is sent, is unchanged.

use crate::error::NetworkError;
use citadel_crypt::ratchets::Ratchet;
use citadel_types::crypto::SecBuffer;
use citadel_user::auth::proposed_credentials::ProposedCredentials;
use citadel_user::client_account::ClientNetworkAccount;

/// A login's credentials: known, or still to be hashed from the account's password.
pub(crate) enum ConnectCredentials<R: Ratchet> {
    Ready(ProposedCredentials),
    Hash {
        cnac: ClientNetworkAccount<R, R>,
        password: SecBuffer,
    },
}

impl<R: Ratchet> ConnectCredentials<R> {
    /// The account name the credentials carry, known before any hashing.
    pub(crate) fn username(&self) -> String {
        match self {
            Self::Ready(credentials) => credentials.username().to_string(),
            Self::Hash { cnac, .. } => cnac.get_username(),
        }
    }

    /// The credentials, hashing the password if there is one.
    pub(crate) async fn resolve(self) -> Result<ProposedCredentials, NetworkError> {
        match self {
            Self::Ready(credentials) => Ok(credentials),
            Self::Hash { cnac, password } => cnac
                .generate_connect_credentials(password)
                .await
                .map_err(|err| NetworkError::generic(err.into_string())),
        }
    }
}
