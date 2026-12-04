//! The approving device's side: it holds the identity key, scans the code, answers the offer,
//! and once the person confirms the short code, seals the new device's certificate to it.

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
    digest: [u8; 32],
    hello: PairingHello,
    keys: PairingKeys,
}

/// The person confirmed the short code on this device; the grant may be sealed.
pub struct ConfirmedApproval(ApproverPairing);

impl ApproverPairing {
    /// Answers `offer`, fetched from the mailbox `code` names, as the identity `identity_key`.
    pub fn begin(
        code: &PairingCode,
        offer: PairingOffer,
        identity_key: Vec<u8>,
        used: &mut UsedOffers,
        now_s: u64,
    ) -> Result<Self, PairingError> {
        let digest = offer.digest();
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
            digest,
            hello,
            keys,
        })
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
