//! The new device's side: it makes the offer, decapsulates the approver's hello, and once the
//! person confirms the short code, opens the grant that certifies it.

use super::sign_in_window::{self, checked_app, committed_digest};
use super::{
    aead, derive, grant_aad, GrantContents, PairingCode, PairingError, PairingHello, PairingKeys,
    PairingOffer, SealedGrant, GRANT_NONCE, PAIRING_KEM,
};
use crate::account_signing_key::AccountSigningKey;
use crate::device_cert::{DeviceCertificate, DeviceId, RevocationList};
use crate::serialization::SyncIO;
use chacha20poly1305::aead::{Aead, Payload};
use citadel_io::RngCore;
use zeroize::Zeroizing;

/// A device waiting to be approved: its key, its one-time KEM key and the offer it published.
pub struct JoiningDevice {
    device_key: AccountSigningKey,
    kem_secret: Zeroizing<Vec<u8>>,
    offer: PairingOffer,
    /// The app a sign-in window signs in for; `None` for a device.
    sign_in_window: Option<String>,
}

/// The approver's hello, decapsulated; waiting for the person to confirm the short code.
pub struct HeardPairing {
    joining: JoiningDevice,
    digest: [u8; 32],
    identity_key: Vec<u8>,
    keys: PairingKeys,
}

/// The person confirmed the short code on this device; a grant may be opened.
pub struct ConfirmedJoin(HeardPairing);

/// A sign-in window let in: the key it enrols with at the server (certified by no one) and the
/// account material.
pub struct JoinedSignInWindow {
    pub device_id: DeviceId,
    pub device_key: AccountSigningKey,
    pub account: Vec<u8>,
}

/// A device the identity certified: what it signs with and what it presents.
pub struct JoinedDevice {
    pub device_key: AccountSigningKey,
    pub identity_key: Vec<u8>,
    pub certificate: DeviceCertificate,
    pub revocations: Option<RevocationList>,
    pub account: Vec<u8>,
}

impl JoiningDevice {
    /// An offer for `device_key`, which is this device's existing account key when it has one (so
    /// peers that pinned it accept the certified identity), or a new key; and for the push wake
    /// key `wake_key_digest` names, when the device has one.
    pub fn new(
        device_key: AccountSigningKey,
        wake_key_digest: Option<[u8; 32]>,
        now_s: u64,
    ) -> Result<Self, PairingError> {
        let mut rng = citadel_io::thread_rng();
        let (mut device_id, mut nonce) = (DeviceId::default(), [0u8; 32]);
        let mut kem_seed = Zeroizing::new([0u8; 64]);
        rng.fill_bytes(&mut device_id);
        rng.fill_bytes(&mut nonce);
        rng.fill_bytes(kem_seed.as_mut());
        Self::from_parts(
            device_key,
            device_id,
            &kem_seed,
            nonce,
            wake_key_digest,
            now_s,
        )
    }

    /// An offer from given parts; [`Self::new`] draws them.
    pub fn from_parts(
        device_key: AccountSigningKey,
        device_id: DeviceId,
        kem_seed: &[u8; 64],
        nonce: [u8; 32],
        wake_key_digest: Option<[u8; 32]>,
        now_s: u64,
    ) -> Result<Self, PairingError> {
        let (kem_key, kem_secret) = citadel_pqcrypto::kem_keypair_from_seed(PAIRING_KEM, kem_seed)
            .map_err(|err| PairingError::Kem(err.into_string()))?;
        let offer = PairingOffer {
            device_id,
            device_key: device_key.public_key(),
            kem_key,
            nonce,
            created_at_s: now_s,
            wake_key_digest,
        };
        Ok(Self {
            device_key,
            kem_secret: Zeroizing::new(kem_secret),
            offer,
            sign_in_window: None,
        })
    }

    /// A sign-in window's offer for `app`: a fresh key no one will certify, no wake key. Its code
    /// commits to `app`, and its grant carries no certificate.
    pub fn sign_in_window(app: String, now_s: u64) -> Result<Self, PairingError> {
        checked_app(&app)?;
        let joining = Self::new(AccountSigningKey::generate(), None, now_s)?;
        Ok(Self {
            sign_in_window: Some(app),
            ..joining
        })
    }

    /// The app this window signs in for; `None` for a device.
    pub fn sign_in_window_app(&self) -> Option<&str> {
        self.sign_in_window.as_deref()
    }

    /// What to publish in the mailbox.
    pub fn offer(&self) -> &PairingOffer {
        &self.offer
    }

    /// What the QR code shows.
    pub fn code(&self) -> PairingCode {
        PairingCode {
            offer_digest: committed_digest(&self.offer, self.sign_in_window.as_deref()),
            sign_in_window: self.sign_in_window.is_some(),
        }
    }

    /// Decapsulates the first hello that answers this offer.
    pub fn receive_hello(self, hello: &PairingHello) -> Result<HeardPairing, PairingError> {
        let shared =
            citadel_pqcrypto::kem_decapsulate(PAIRING_KEM, &hello.kem_ciphertext, &self.kem_secret)
                .map_err(|err| PairingError::Kem(err.into_string()))?;
        let digest = committed_digest(&self.offer, self.sign_in_window.as_deref());
        let keys = derive(&shared, &digest, hello);
        Ok(HeardPairing {
            joining: self,
            digest,
            identity_key: hello.identity_key.clone(),
            keys,
        })
    }
}

impl HeardPairing {
    /// The code to show; it matches the approver's only if this hello is the approver's.
    pub fn short_code(&self) -> &str {
        &self.keys.short_code
    }

    /// The person saw the same code on both screens.
    pub fn confirm(self) -> ConfirmedJoin {
        ConfirmedJoin(self)
    }
}

impl ConfirmedJoin {
    /// Opens `grant` and checks that it certifies this device under the identity the hello named.
    pub fn open(self, grant: &SealedGrant) -> Result<JoinedDevice, PairingError> {
        let heard = self.0;
        if heard.joining.sign_in_window.is_some() {
            return Err(PairingError::WrongKind);
        }
        let aad = grant_aad(&heard.digest);
        let plaintext = aead(&heard.keys.grant_key)
            .decrypt(
                (&GRANT_NONCE).into(),
                Payload {
                    msg: &grant.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| PairingError::GrantUnreadable)?;
        let contents = GrantContents::deserialize_from_vector(&plaintext)
            .map_err(|err| PairingError::GrantInvalid(err.into_string()))?;
        let invalid = |why: String| Err(PairingError::GrantInvalid(why));
        let (offer, identity_key) = (&heard.joining.offer, &heard.identity_key);
        if let Err(err) = contents.certificate.verify(identity_key) {
            return invalid(err.to_string());
        }
        if contents.certificate.device_key != offer.device_key
            || contents.certificate.device_id != offer.device_id
            || contents.certificate.wake_key_digest != offer.wake_key_digest
        {
            return invalid("the certificate is for another device".into());
        }
        if let Some(list) = &contents.revocations {
            if let Err(err) = list.verify(identity_key) {
                return invalid(err.to_string());
            }
            if list.revokes(&offer.device_id) {
                return invalid("the grant's own list revokes this device".into());
            }
        }
        Ok(JoinedDevice {
            device_key: heard.joining.device_key,
            identity_key: heard.identity_key,
            certificate: contents.certificate,
            revocations: contents.revocations,
            account: contents.account,
        })
    }

    /// Opens a sign-in window's `grant`: the account material, and no certificate. Refuses on a
    /// device's pairing.
    pub fn open_sign_in_window(
        self,
        grant: &SealedGrant,
    ) -> Result<JoinedSignInWindow, PairingError> {
        let heard = self.0;
        if heard.joining.sign_in_window.is_none() {
            return Err(PairingError::WrongKind);
        }
        let account = sign_in_window::open(&heard.keys, &heard.digest, grant)?;
        Ok(JoinedSignInWindow {
            device_id: heard.joining.offer.device_id,
            device_key: heard.joining.device_key,
            account,
        })
    }
}
