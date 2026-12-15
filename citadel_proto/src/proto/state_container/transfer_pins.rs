//! The key a file transfer was sealed under stays usable until the transfer ends.
//!
//! A transfer is scrambled and sealed under one ratchet, the latest when it started, and every
//! packet of it (its group headers, payload and acknowledgements, both ways) carries that version.
//! Messages on the same connection rekey it meanwhile, and each end keeps only a window of recent
//! versions: once the transfer's version left that window, its packets found no key and were
//! dropped, and the transfer hung (64 MiB with a message every 10 ms never finished).
//!
//! So each end pins the transfer's ratchet for as long as its record of the transfer lives: the
//! sender from the start, the receiver from the file header it validated. A pinned ratchet
//! answers only for that peer and that version, and only for file-transfer packets
//! ([`get_transfer_safe_ratchet`] is called only by those paths, and only once the connection's own
//! window no longer holds the version). The sender already holds this key for the whole transfer;
//! the receiver now holds it for as long. When rekeys happen is unchanged.

use crate::inner_arg::ExpectedInnerTarget;
use crate::proto::packet_crafter::peer_cmd::C2S_IDENTITY_CID;
use crate::proto::packet_processor::primary_group_packet::get_orientation_safe_ratchet;
use crate::proto::state_container::StateContainerInner;
use citadel_crypt::ratchets::Ratchet;
use citadel_io::Mutex;
use std::collections::HashMap;
use std::sync::Arc;

/// (peer, ratchet version): the peer as `get_orientation_safe_ratchet` keys it.
type PinKey = (u64, u32);

/// The ratchets file transfers in progress were sealed under, each with how many transfers use it.
pub(crate) struct TransferPins<R: Ratchet> {
    pins: Arc<Mutex<HashMap<PinKey, (R, usize)>>>,
}

impl<R: Ratchet> Default for TransferPins<R> {
    fn default() -> Self {
        Self {
            pins: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl<R: Ratchet> TransferPins<R> {
    /// Keeps `ratchet` usable for packets from `peer` until the returned pin is dropped.
    pub(crate) fn pin(&self, peer: u64, ratchet: R) -> TransferPin {
        let key = (peer, ratchet.version());
        self.pins.lock().entry(key).or_insert((ratchet, 0)).1 += 1;
        let pins = Arc::downgrade(&self.pins);
        TransferPin::new(move || {
            let Some(pins) = pins.upgrade() else { return };
            let mut pins = pins.lock();
            if let Some((_, users)) = pins.get_mut(&key) {
                *users -= 1;
                if *users == 0 {
                    let _ = pins.remove(&key);
                }
            }
        })
    }

    /// The ratchet of `version` a transfer with `peer` still uses.
    pub(crate) fn get(&self, peer: u64, version: u32) -> Option<R> {
        self.pins
            .lock()
            .get(&(peer, version))
            .map(|(ratchet, _)| ratchet.clone())
    }
}

/// Held by a transfer's record; dropping it runs `unpin`, which lets the transfer's ratchet go.
pub(crate) struct TransferPin {
    unpin: Option<Box<dyn FnOnce() + Send + Sync>>,
}

impl TransferPin {
    pub(crate) fn new(unpin: impl FnOnce() + Send + Sync + 'static) -> Self {
        Self {
            unpin: Some(Box::new(unpin)),
        }
    }
}

impl Drop for TransferPin {
    fn drop(&mut self) {
        if let Some(unpin) = self.unpin.take() {
            unpin();
        }
    }
}

/// The peer a packet's ratchet is looked up for, as [`get_orientation_safe_ratchet`] does: the
/// original sender of a proxied packet, else this session's server.
pub(crate) fn pin_peer(proxy_cid_info: Option<(u64, u64)>) -> u64 {
    proxy_cid_info.map_or(C2S_IDENTITY_CID, |(original_session_cid, _)| {
        original_session_cid
    })
}

/// The ratchet a file-transfer packet of `version` opens with: the connection's own, while its
/// window holds the version, else the one a transfer with that peer pinned. True when only the
/// pin had it. Only a transfer's packets may be opened this way.
pub(crate) fn get_transfer_safe_ratchet<R: Ratchet>(
    version: u32,
    state_container: &dyn ExpectedInnerTarget<StateContainerInner<R>>,
    proxy_cid_info: Option<(u64, u64)>,
) -> Option<(R, bool)> {
    if let Some(ratchet) = get_orientation_safe_ratchet(version, state_container, proxy_cid_info) {
        return Some((ratchet, false));
    }
    state_container
        .transfer_pins
        .get(pin_peer(proxy_cid_info), version)
        .map(|ratchet| (ratchet, true))
}
