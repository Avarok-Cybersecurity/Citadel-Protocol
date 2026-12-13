//! The approving device's side: it holds the identity key, scans the code, answers the offer,
//! and once the person confirms the short code, seals the new device's certificate to it.

use super::sign_in_window::{self, checked_app, committed_digest};
use super::{
    derive, seal_contents, GrantContents, PairingCode, PairingError, PairingHello, PairingKeys,
    PairingOffer, SealedGrant, OFFER_LIFETIME_S, PAIRING_KEM,
};
use crate::account_signing_key::AccountSigningKey;
use crate::device_cert::{DeviceCertificate, RevocationList, DEVICE_KEY_LEN};
use std::collections::HashMap;

/// The offers an approver has answered, by nonce, kept while they could still be presented.
/// Persist it with the approving account so a restart does not forget them.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UsedOffers {
    seen: HashMap<[u8; 32], u64>,
}

impl UsedOffers {
    /// An approver that has answered no offer.
    pub fn none() -> Self {
        Self {
            seen: HashMap::new(),
        }
    }

    /// Records `offer` as answered; refuses one already answered. Offers too old to present are
    /// forgotten, which keeps the record bounded.
    pub fn claim(&mut self, offer: &PairingOffer, now_s: u64) -> Result<(), PairingError> {
        self.seen
            .retain(|_, created| now_s.abs_diff(*created) <= OFFER_LIFETIME_S);
        if self.seen.contains_key(&offer.nonce) {
            return Err(PairingError::Replayed);
        }
        let _ = self.seen.insert(offer.nonce, offer.created_at_s);
        Ok(())
    }
}

/// An offer answered, waiting for the person to confirm the short code.
pub struct ApproverPairing {
    offer: PairingOffer,
    /// The app a sign-in window signs in for; `None` for a device.
    sign_in_window: Option<String>,
    digest: [u8; 32],
    hello: PairingHello,
    keys: PairingKeys,
}

/// The person confirmed the short code on this device; the grant may be sealed.
pub struct ConfirmedApproval(ApproverPairing);

impl ApproverPairing {
    /// Answers a device's `offer`, fetched from the mailbox `code` names, as the identity
    /// `identity_key`. Refuses a sign-in window's code.
    pub fn begin(
        code: &PairingCode,
        offer: PairingOffer,
        identity_key: Vec<u8>,
        used: &mut UsedOffers,
        now_s: u64,
    ) -> Result<Self, PairingError> {
        Self::answer(code, offer, None, identity_key, used, now_s)
    }

    /// Answers a sign-in window's `offer` for `app`, which its code commits to. Refuses a device's
    /// code: a window is never certified.
    pub fn begin_sign_in_window(
        code: &PairingCode,
        offer: PairingOffer,
        app: String,
        identity_key: Vec<u8>,
        used: &mut UsedOffers,
        now_s: u64,
    ) -> Result<Self, PairingError> {
        checked_app(&app)?;
        Self::answer(code, offer, Some(app), identity_key, used, now_s)
    }

    fn answer(
        code: &PairingCode,
        offer: PairingOffer,
        sign_in_window: Option<String>,
        identity_key: Vec<u8>,
        used: &mut UsedOffers,
        now_s: u64,
    ) -> Result<Self, PairingError> {
        if code.sign_in_window != sign_in_window.is_some() {
            return Err(PairingError::WrongKind);
        }
        let digest = committed_digest(&offer, sign_in_window.as_deref());
        if digest != code.offer_digest {
            return Err(PairingError::OfferMismatch);
        }
        if now_s.abs_diff(offer.created_at_s) > OFFER_LIFETIME_S {
            return Err(PairingError::OfferExpired);
        }
        if offer.device_key.len() != DEVICE_KEY_LEN {
            return Err(PairingError::GrantInvalid("the offered device key".into()));
        }
        let (kem_ciphertext, shared) =
            citadel_pqcrypto::kem_encapsulate(PAIRING_KEM, &offer.kem_key)
                .map_err(|err| PairingError::Kem(err.into_string()))?;
        used.claim(&offer, now_s)?;
        let hello = PairingHello {
            identity_key,
            kem_ciphertext,
        };
        let keys = derive(&shared, &digest, &hello);
        Ok(Self {
            offer,
            sign_in_window,
            digest,
            hello,
            keys,
        })
    }

    /// The app this pairing signs a window in for, which the person must be shown; `None` for a
    /// device.
    pub fn sign_in_window(&self) -> Option<&str> {
        self.sign_in_window.as_deref()
    }

    /// What to send the new device.
    pub fn hello(&self) -> &PairingHello {
        &self.hello
    }

    /// The code to show; the new device shows the same one only if it heard this hello.
    pub fn short_code(&self) -> &str {
        &self.keys.short_code
    }

    pub fn offer(&self) -> &PairingOffer {
        &self.offer
    }

    /// The person saw the same code on both screens.
    pub fn confirm(self) -> ConfirmedApproval {
        ConfirmedApproval(self)
    }
}

impl ConfirmedApproval {
    pub fn offer(&self) -> &PairingOffer {
        &self.0.offer
    }

    pub fn sign_in_window(&self) -> Option<&str> {
        self.0.sign_in_window()
    }

    /// Seals `account` to a sign-in window, with no certificate. Refuses a device's pairing.
    pub fn seal_sign_in_window(self, account: Vec<u8>) -> Result<SealedGrant, PairingError> {
        let pairing = self.0;
        if pairing.sign_in_window.is_none() {
            return Err(PairingError::WrongKind);
        }
        sign_in_window::seal(&pairing.keys, &pairing.digest, &account)
    }

    /// Certifies the offered device under `identity` and seals the grant to it.
    pub fn seal(
        self,
        identity: &AccountSigningKey,
        epoch: u64,
        revocations: Option<RevocationList>,
        account: Vec<u8>,
        now_s: u64,
    ) -> Result<SealedGrant, PairingError> {
        let pairing = self.0;
        if pairing.sign_in_window.is_some() {
            return Err(PairingError::WrongKind);
        }
        if identity.public_key() != pairing.hello.identity_key {
            return Err(PairingError::GrantInvalid(
                "the identity sealing is not the one the hello named".into(),
            ));
        }
        let certificate = DeviceCertificate::issue(
            identity,
            pairing.offer.device_id,
            pairing.offer.device_key.clone(),
            now_s,
            epoch,
            pairing.offer.wake_key_digest,
        )
        .map_err(|err| PairingError::GrantInvalid(err.to_string()))?;
        let contents = GrantContents {
            certificate,
            revocations,
            account,
        };
        seal_contents(&pairing.keys, &pairing.digest, &contents)
    }
}
