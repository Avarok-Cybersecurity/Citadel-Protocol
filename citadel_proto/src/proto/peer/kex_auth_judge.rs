//! Deciding on a peer's signed stage: which identity it speaks for, whether that matches the pin,
//! whether its device is revoked, and what to keep. Pure ([`judge`]); [`authenticate`] runs the
//! decision through the application's port.
//!
//! | Pinned for the peer | Stage signed by | Outcome |
//! |---|---|---|
//! | nothing | identity `I`, or a device `I` certified | pin `I` |
//! | `I` | `I`, or a device `I` certified and has not revoked | verified |
//! | `I` | a device `I` revoked | refused |
//! | a device key `D` | a device `D` whose certificate `I` made | pin moves to `I` (migration) |
//! | anything else | a valid key | refused as changed, reported |
//!
//! A signature is checked before any pin is consulted, so a stage that does not verify can
//! neither pin a key nor report a changed one. A migration is safe because the device's own
//! signature covers the identity key and the certificate (`kex_auth_device`): only the holder of
//! the pinned key `D` can move the pin, and only to the identity that certified `D`.

use super::kex_auth::{verify, KexAuth, P2pKexIdentities, PeerKexIdentity, PinUpdate};
use citadel_io::ErrorCode;
use citadel_user::device_cert::{fresher, DeviceId, RevocationList};

/// What [`judge`] found, before the port records anything.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Judged {
    /// Signed for an identity this peer may present; `save` is what the port must keep first.
    Accepted {
        identity_key: Vec<u8>,
        device: Option<DeviceId>,
        save: Option<PinUpdate>,
    },
    /// Signed by a valid key other than the pinned one.
    Changed(Vec<u8>),
    /// Unsigned, with nothing pinned.
    Unsigned,
}

/// A stage that may not build a link.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    BadSignature(String),
    MissingSignature,
    BadRevocations(String),
    /// The device is in the identity's revocation list; `save` keeps a fresher list first.
    Revoked {
        device: DeviceId,
        save: Option<PinUpdate>,
    },
}

/// The decision, pure (see the module docs).
pub(crate) fn judge(
    pinned: Option<&[u8]>,
    known: Option<&RevocationList>,
    auth: Option<&KexAuth>,
    body: &[u8],
) -> Result<Judged, Refused> {
    let Some(auth) = auth else {
        return match pinned {
            Some(_) => Err(Refused::MissingSignature),
            None => Ok(Judged::Unsigned),
        };
    };
    let certificate = verify(auth, body).map_err(Refused::BadSignature)?;
    if let Some(list) = &auth.revocations {
        list.verify(&auth.identity_key)
            .map_err(|err| Refused::BadRevocations(err.to_string()))?;
    }
    let identity_key = auth.identity_key.clone();
    let pin_is_identity = pinned == Some(identity_key.as_slice());
    let migrates_from = certificate
        .filter(|cert| pinned == Some(cert.device_key.as_slice()))
        .map(|cert| cert.device_key.clone());
    if pinned.is_some() && !pin_is_identity && migrates_from.is_none() {
        return Ok(Judged::Changed(identity_key));
    }
    let known = known.filter(|_| pin_is_identity);
    let effective = fresher(known, auth.revocations.as_ref()).cloned();
    let fresher_list = effective.is_some() && effective.as_ref() != known;
    let save = (pinned.is_none() || migrates_from.is_some() || fresher_list).then(|| PinUpdate {
        identity_key: identity_key.clone(),
        replaces: migrates_from,
        revocations: effective.clone(),
    });
    let device = certificate.map(|cert| cert.device_id);
    if let (Some(device), Some(list)) = (device, &effective) {
        if list.revokes(&device) {
            let save = save.filter(|_| pin_is_identity);
            return Err(Refused::Revoked { device, save });
        }
    }
    Ok(Judged::Accepted {
        identity_key,
        device,
        save,
    })
}

/// The peer's stage, checked and recorded through the port. `Err` is the refusal's error text
/// for the kernel and the peer. Awaits the port, so it is called with no state held.
pub(crate) async fn authenticate(
    port: Option<&P2pKexIdentities>,
    local_cid: u64,
    peer_cid: u64,
    auth: Option<&KexAuth>,
    body: &[u8],
) -> Result<PeerKexIdentity, String> {
    let Some(port) = port else {
        return Ok(PeerKexIdentity::Unsigned);
    };
    let pinned = port.pinned_key(local_cid, peer_cid);
    let known = port.revocations(local_cid, peer_cid);
    let not_saved =
        |why: String| citadel_io::error!(ErrorCode::P2pKexPinNotSaved, peer_cid, why).into_string();
    match judge(pinned.as_deref(), known.as_ref(), auth, body) {
        Ok(Judged::Accepted {
            identity_key,
            device,
            save,
        }) => {
            if let Some(update) = save {
                port.save_pin(local_cid, peer_cid, &update)
                    .await
                    .map_err(not_saved)?;
            }
            Ok(PeerKexIdentity::Signed {
                identity_key,
                device,
            })
        }
        Ok(Judged::Unsigned) => Ok(PeerKexIdentity::Unsigned),
        Ok(Judged::Changed(presented)) => {
            port.peer_key_changed(local_cid, peer_cid, &presented);
            Err(citadel_io::error!(ErrorCode::P2pKexPeerKeyChanged, peer_cid).into_string())
        }
        Err(Refused::Revoked { device, save }) => {
            if let Some(update) = save {
                port.save_pin(local_cid, peer_cid, &update)
                    .await
                    .map_err(not_saved)?;
            }
            let device = device
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            Err(citadel_io::error!(ErrorCode::P2pKexDeviceRevoked, peer_cid, device).into_string())
        }
        Err(Refused::MissingSignature) => {
            Err(citadel_io::error!(ErrorCode::P2pKexSignatureMissing, peer_cid).into_string())
        }
        Err(Refused::BadSignature(why)) => {
            Err(citadel_io::error!(ErrorCode::P2pKexSignatureInvalid, peer_cid, why).into_string())
        }
        Err(Refused::BadRevocations(why)) => {
            Err(
                citadel_io::error!(ErrorCode::P2pKexRevocationsInvalid, peer_cid, why)
                    .into_string(),
            )
        }
    }
}
