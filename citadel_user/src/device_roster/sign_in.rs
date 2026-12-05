//! What an enrolled device keeps to sign in with no password: its id and its ML-KEM sign-in key.
//! The server keeps only the key's encapsulation key, and challenges it as it challenges a resume
//! credential's key; the SYN must also have been sealed under the device's own bundle.

use crate::auth::pq::kem::{EncapsulationKey, FactorKeypair, SEED_LEN};
use crate::auth::pq::resume::DeviceKey;
use crate::device_cert::DeviceId;
use crate::misc::AccountError;
use citadel_io::{error, ErrorCode};
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct DeviceSignIn {
    pub device_id: DeviceId,
    key: DeviceKey,
}

impl std::fmt::Debug for DeviceSignIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DeviceSignIn({:02x?}..)", &self.device_id[..4])
    }
}

impl DeviceSignIn {
    /// A fresh sign-in key for `device_id`, from the platform CSPRNG.
    pub fn generate(device_id: DeviceId) -> Self {
        Self {
            device_id,
            key: DeviceKey::generate(),
        }
    }

    /// `device_id ‖ seed`, for the device's own storage. Secret.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(16 + SEED_LEN));
        bytes.extend_from_slice(&self.device_id);
        bytes.extend_from_slice(self.key.seed());
        bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AccountError> {
        let malformed = || error!(ErrorCode::PqSignInMalformed, "a device sign-in key");
        let (id, seed) = bytes.split_at_checked(16).ok_or_else(malformed)?;
        let device_id = DeviceId::try_from(id).map_err(|_| malformed())?;
        let seed = Zeroizing::new(<[u8; SEED_LEN]>::try_from(seed).map_err(|_| malformed())?);
        Ok(Self {
            device_id,
            key: DeviceKey::from_seed(*seed),
        })
    }

    pub fn encapsulation_key(&self) -> Result<EncapsulationKey, AccountError> {
        Ok(self.keypair()?.encapsulation_key().clone())
    }

    pub(crate) fn keypair(&self) -> Result<FactorKeypair, AccountError> {
        self.key.keypair()
    }
}
