//! A P2P key exchange is authenticated end to end by each account's identity key.
//!
//! Each side signs its own stage with its account's ML-DSA-65 identity key: the initiator its
//! Stage0, the responder its Stage1. The signature covers a transcript naming both CIDs, the
//! connection's id, the digest of the Stage0 and, for the responder, of its Stage1, and the
//! signer's role. The other side checks the signature under the key the stage names, then that
//! key against the one pinned for the peer. The server relays both stages unchanged and cannot
//! answer either with keys of its own: a stage it alters no longer verifies, and a stage it signs
//! itself carries a key other than the pinned one.
//!
//! ```text
//! body = u64be(initiator_cid) ‖ u64be(responder_cid) ‖ u128be(connection_id)
//!      ‖ SHA3-256(stage0) ‖ [responder only] SHA3-256(stage1) ‖ u8(role)
//! sig  = ML-DSA-65.Sign(sk_identity, "citadel-p2p-kex-v1" ‖ 0x00 ‖ body)
//! ```
//!
//! The digests cover what the sender wrote, never what the server adds: Stage0's KEM transfer,
//! security settings, UDP mode and connection id; Stage1's KEM transfer, file-transfer flag and
//! echoed connection id (the server fills in Stage1's NAT info).
//!
//! A device other than the one holding the identity key signs with its own key and presents the
//! identity key's certificate for it (`citadel_user::device_cert`). Its signature is made under
//! `KEX_DEVICE_DOMAIN` and also covers the identity key and the certificate's signature, so a
//! relay cannot move the certificate under another identity:
//!
//! ```text
//! sig  = ML-DSA-65.Sign(sk_device, "citadel-p2p-kex-v2" ‖ 0x00 ‖ SHA3-256(identity_key)
//!                                   ‖ SHA3-256(cert.signature) ‖ body)
//! ```
//!
//! Peers pin the identity key, so any certified device verifies; one in the identity's revocation
//! list (the freshest the peer has verified, or one the stage carries) is refused. A peer that
//! pinned a device's own key from before certificates moves its pin to the identity that
//! certifies that key (`kex_auth_judge`).
//!
//! The keys and the pins are the application's, behind [`P2pKexIdentity`]; this module only
//! decides. A peer with no pin that sends no signature (an account with no identity key) still
//! connects, as [`PeerKexIdentity::Unsigned`]. A peer with a pin must sign with the pinned key.

use super::kex_auth_device::device_transcript_message;
use crate::proto::peer::p2p_seal_binding::P2pSealContext;
use crate::proto::remote::Ticket;
use citadel_types::crypto::SigAlgorithm;
use citadel_types::proto::{SessionSecuritySettings, UdpMode};
use citadel_user::account_signing_key::AccountSigningKey;
use citadel_user::device_cert::{DeviceCertificate, DeviceId, RevocationList};
use citadel_user::serialization::SyncIO;
use futures::future::BoxFuture;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::sync::Arc;

/// The domain every transcript signature by the identity key itself is made under.
pub const KEX_TRANSCRIPT_DOMAIN: &[u8] = b"citadel-p2p-kex-v1";
/// The domain every transcript signature by a certified device is made under.
pub const KEX_DEVICE_DOMAIN: &[u8] = b"citadel-p2p-kex-v2";

/// One stage's signature and the identity it speaks for.
#[derive(Clone, Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct KexAuth {
    /// The account's encoded ML-DSA-65 identity public key: the key peers pin.
    pub identity_key: Vec<u8>,
    /// ML-DSA-65 (pure, empty context): by the identity key over `transcript_message(body)`
    /// when `device` is `None`, otherwise by the certified device key over
    /// `device_transcript_message`.
    pub signature: Vec<u8>,
    /// The identity key's certificate for the device that signed, when it is not the identity.
    pub device: Option<DeviceCertificate>,
    /// The identity's freshest revocation list the sender knows; it verifies on its own.
    pub revocations: Option<RevocationList>,
}

/// The stage a signature is for, with the digests its transcript covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KexStage {
    /// The initiator's Stage0.
    Initiator { stage0: [u8; 32] },
    /// The responder's Stage1, which answers that Stage0.
    Responder { stage0: [u8; 32], stage1: [u8; 32] },
}

impl KexStage {
    fn role(&self) -> u8 {
        match self {
            KexStage::Initiator { .. } => 0,
            KexStage::Responder { .. } => 1,
        }
    }
}

/// The application's identity keys and its pins of its peers' keys. The node never calls it
/// while it holds its own state: a pin may be awaited on storage.
pub trait P2pKexIdentity: Send + Sync {
    /// `local_cid`'s signature over `KEX_TRANSCRIPT_DOMAIN ‖ 0x00 ‖ body`, with its identity key;
    /// `None` when the account has no identity key, and its stage goes unsigned.
    fn sign(&self, local_cid: u64, body: &[u8]) -> Option<KexAuth>;
    /// The identity key `local_cid` pinned for `peer_cid`, if any.
    fn pinned_key(&self, local_cid: u64, peer_cid: u64) -> Option<Vec<u8>>;
    /// The freshest revocation list `local_cid` verified for `peer_cid`'s pinned identity.
    fn revocations(&self, local_cid: u64, peer_cid: u64) -> Option<RevocationList>;
    /// Keep `update` for `peer_cid`, durably: its first verified identity, a pin moved from a
    /// device key to the identity that certifies it, or a fresher revocation list. The exchange
    /// goes on, and is reported verified, only once this resolves `Ok`; an `Err` refuses it.
    fn save_pin(
        &self,
        local_cid: u64,
        peer_cid: u64,
        update: &PinUpdate,
    ) -> BoxFuture<'static, Result<(), String>>;
    /// `peer_cid` signed with a verified key other than its pin. The exchange is refused; the
    /// pin stays until the person accepts the presented key.
    fn peer_key_changed(&self, local_cid: u64, peer_cid: u64, presented: &[u8]);
}

/// How a node holds its [`P2pKexIdentity`].
pub type P2pKexIdentities = Arc<dyn P2pKexIdentity>;

/// What [`P2pKexIdentity::save_pin`] keeps for a peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinUpdate {
    /// The identity key to pin.
    pub identity_key: Vec<u8>,
    /// The device key pinned before, which certified this identity's key: a migration.
    pub replaces: Option<Vec<u8>>,
    /// The identity's freshest verified revocation list, to keep with the pin.
    pub revocations: Option<RevocationList>,
}

/// What a P2P channel's key exchange proved about the peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerKexIdentity {
    /// The peer's stage was signed for this identity key, the one pinned for it: by the key
    /// itself (`device: None`) or by the certified device named.
    Signed {
        identity_key: Vec<u8>,
        device: Option<DeviceId>,
    },
    /// The peer sent no signature and has no pin, or this node holds no identity port.
    Unsigned,
}

/// `SHA3-256` of the Stage0 fields the initiator wrote.
pub(crate) fn stage0_digest(
    transfer: &[u8],
    settings: SessionSecuritySettings,
    udp_mode: UdpMode,
    connection: Ticket,
) -> Option<[u8; 32]> {
    digest((transfer, settings, udp_mode, connection))
}

/// `SHA3-256` of the Stage1 fields the responder wrote.
pub(crate) fn stage1_digest(
    transfer: &[u8],
    file_transfer_compat: bool,
    connection: Ticket,
) -> Option<[u8; 32]> {
    digest((transfer, file_transfer_compat, connection))
}

fn digest<'a, F: Serialize + Deserialize<'a>>(fields: F) -> Option<[u8; 32]> {
    Some(Sha3_256::digest(fields.serialize_to_vector().ok()?).into())
}

/// The transcript body a stage's signature covers (see the module docs).
pub(crate) fn transcript_body(context: &P2pSealContext, stage: &KexStage) -> Vec<u8> {
    let mut body = Vec::with_capacity(8 + 8 + 16 + 32 + 32 + 1);
    body.extend_from_slice(&context.initiator.to_be_bytes());
    body.extend_from_slice(&context.responder.to_be_bytes());
    body.extend_from_slice(&context.connection.0.to_be_bytes());
    match stage {
        KexStage::Initiator { stage0 } => body.extend_from_slice(stage0),
        KexStage::Responder { stage0, stage1 } => {
            body.extend_from_slice(stage0);
            body.extend_from_slice(stage1);
        }
    }
    body.push(stage.role());
    body
}

/// `KEX_TRANSCRIPT_DOMAIN ‖ 0x00 ‖ body`: the bytes the identity key signs.
pub fn transcript_message(body: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(KEX_TRANSCRIPT_DOMAIN.len() + 1 + body.len());
    message.extend_from_slice(KEX_TRANSCRIPT_DOMAIN);
    message.push(0);
    message.extend_from_slice(body);
    message
}

impl KexAuth {
    /// The identity key's own signature over `transcript_message(body)`: what
    /// [`P2pKexIdentity::sign`] returns on the device that holds the identity key, and on an
    /// account from before certificates. `revocations` is the identity's current list, if any.
    pub fn sign_with(
        key: &AccountSigningKey,
        revocations: Option<RevocationList>,
        body: &[u8],
    ) -> Self {
        Self {
            identity_key: key.public_key(),
            signature: key.sign(&transcript_message(body)),
            device: None,
            revocations,
        }
    }
}

/// Whether `auth` is a valid signature over `body` for the identity it names: by that key, or by
/// a device it certified. Returns the certificate the signature was checked under, if any.
pub fn verify<'a>(auth: &'a KexAuth, body: &[u8]) -> Result<Option<&'a DeviceCertificate>, String> {
    let (message, signer) = match &auth.device {
        None => (transcript_message(body), &auth.identity_key),
        Some(certificate) => {
            certificate
                .verify(&auth.identity_key)
                .map_err(|err| format!("device certificate: {err}"))?;
            let message = device_transcript_message(body, &auth.identity_key, certificate);
            (message, &certificate.device_key)
        }
    };
    citadel_pqcrypto::signature_verify(message, &auth.signature, signer, SigAlgorithm::MlDsa65)
        .map_err(|err| err.into_string())?;
    Ok(auth.device.as_ref())
}

pub(crate) use super::kex_auth_judge::authenticate;

/// This side's signature for its stage: every stage is signed when this account has an
/// identity key, whichever side it is.
pub(crate) fn sign_stage(
    port: Option<&P2pKexIdentities>,
    local_cid: u64,
    context: &P2pSealContext,
    stage: &KexStage,
) -> Option<KexAuth> {
    port?.sign(local_cid, &transcript_body(context, stage))
}

#[cfg(test)]
#[path = "kex_auth_tests.rs"]
mod tests;
