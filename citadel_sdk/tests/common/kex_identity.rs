//! An account's identity key and its pins of peers' keys, in memory: the port an agent supplies
//! with a persistent store. Real ML-DSA-65 keys.

use citadel_sdk::prelude::{
    DeviceCertificate, KexAuth, P2pKexIdentity, PeerKexIdentity, PinUpdate, RevocationList,
};
use citadel_user::account_signing_key::AccountSigningKey;
use futures::future::BoxFuture;
use std::collections::HashMap;
use std::sync::Mutex;

pub struct Key(AccountSigningKey);

impl Key {
    pub fn new(byte: u8) -> Self {
        Key(AccountSigningKey::from_seed([byte; 32]))
    }

    pub fn public(&self) -> Vec<u8> {
        self.0.public_key()
    }

    pub fn signing(&self) -> &AccountSigningKey {
        &self.0
    }
}

/// How this account signs its stages.
enum Signer {
    /// With the identity key itself.
    Identity(Key),
    /// With a device key the identity certified.
    Device {
        device: Key,
        identity_key: Vec<u8>,
        certificate: DeviceCertificate,
    },
    /// Not at all: an account with no identity key.
    Legacy,
}

#[derive(Default)]
struct State {
    pins: HashMap<u64, Vec<u8>>,
    lists: HashMap<u64, RevocationList>,
    /// Read as the pin of every peer not pinned yet: a key pinned before this test ran.
    another: Option<Vec<u8>>,
    /// Read as the list of every peer with none kept yet.
    known_list: Option<RevocationList>,
    saved: Vec<PinUpdate>,
    changes: Vec<(u64, Vec<u8>)>,
    channel: Option<PeerKexIdentity>,
}

pub struct Store {
    signer: Signer,
    state: Mutex<State>,
}

impl Store {
    fn with(signer: Signer) -> Self {
        Store {
            signer,
            state: Mutex::default(),
        }
    }

    pub fn new(key: Key) -> Self {
        Self::with(Signer::Identity(key))
    }

    /// An account with no identity key.
    pub fn legacy() -> Self {
        Self::with(Signer::Legacy)
    }

    /// A device `identity_key` certified, signing with `device`.
    pub fn device(device: Key, identity_key: Vec<u8>, certificate: DeviceCertificate) -> Self {
        Self::with(Signer::Device {
            device,
            identity_key,
            certificate,
        })
    }

    /// An account that pinned, for its peer, a key the peer no longer signs with.
    pub fn pinned_to_another(key: Key) -> Self {
        Self::new(key).pinning(Key::new(99).public(), None)
    }

    /// This account already pinned `key` for its peer, and keeps `list` for it.
    pub fn pinning(self, key: Vec<u8>, list: Option<RevocationList>) -> Self {
        {
            let mut state = self.state.lock().unwrap();
            state.another = Some(key);
            state.known_list = list;
        }
        self
    }

    pub fn changes(&self) -> Vec<(u64, Vec<u8>)> {
        self.state.lock().unwrap().changes.clone()
    }

    pub fn saved(&self) -> Vec<PinUpdate> {
        self.state.lock().unwrap().saved.clone()
    }

    /// The person accepts the key a change reported.
    pub fn accept(&self, peer_cid: u64, key: Vec<u8>) {
        let mut state = self.state.lock().unwrap();
        state.another = None;
        state.pins.insert(peer_cid, key);
    }

    pub fn record_channel(&self, identity: Option<PeerKexIdentity>) {
        self.state.lock().unwrap().channel = identity;
    }

    pub fn channel(&self) -> Option<PeerKexIdentity> {
        self.state.lock().unwrap().channel.clone()
    }
}

impl P2pKexIdentity for Store {
    fn sign(&self, _local_cid: u64, body: &[u8]) -> Option<KexAuth> {
        match &self.signer {
            Signer::Identity(key) => Some(KexAuth::sign_with(key.signing(), None, body)),
            Signer::Device {
                device,
                identity_key,
                certificate,
            } => Some(KexAuth::sign_as_device(
                device.signing(),
                identity_key.clone(),
                certificate.clone(),
                None,
                body,
            )),
            Signer::Legacy => None,
        }
    }

    fn pinned_key(&self, _local_cid: u64, peer_cid: u64) -> Option<Vec<u8>> {
        let state = self.state.lock().unwrap();
        state
            .pins
            .get(&peer_cid)
            .or(state.another.as_ref())
            .cloned()
    }

    fn revocations(&self, _local_cid: u64, peer_cid: u64) -> Option<RevocationList> {
        let state = self.state.lock().unwrap();
        state
            .lists
            .get(&peer_cid)
            .or(state.known_list.as_ref())
            .cloned()
    }

    fn save_pin(
        &self,
        _local_cid: u64,
        peer_cid: u64,
        update: &PinUpdate,
    ) -> BoxFuture<'static, Result<(), String>> {
        let mut state = self.state.lock().unwrap();
        state.pins.insert(peer_cid, update.identity_key.clone());
        if let Some(list) = &update.revocations {
            state.lists.insert(peer_cid, list.clone());
        }
        state.saved.push(update.clone());
        Box::pin(async { Ok(()) })
    }

    fn peer_key_changed(&self, _local_cid: u64, peer_cid: u64, presented: &[u8]) {
        let mut state = self.state.lock().unwrap();
        state.changes.push((peer_cid, presented.to_vec()));
    }
}
