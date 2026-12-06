//! A node's live sessions, by account and device.
//!
//! A server holds one session per signed-in device, so several devices of one account are
//! signed in at once (`docs/MULTI-DEVICE-SESSIONS.md` in the workspace). A client holds one
//! session per account: it is one device. Every lookup names which it means: one device's
//! session ([`SessionMap::get`]), every device of an account ([`SessionMap::of_cid`]), or the
//! client's single session for an account ([`SessionMap::sole`]).

use citadel_user::device_cert::DeviceId;
use std::collections::HashMap;

/// One device's session of one account.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionKey {
    pub cid: u64,
    pub device: DeviceId,
}

impl SessionKey {
    pub fn new(cid: u64, device: DeviceId) -> Self {
        Self { cid, device }
    }
}

/// What a connect attempt or a stop is about: one device's session (a server, which holds every
/// signed-in device of an account at once), or an account's session (a client, which is one
/// device).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AdmissionTarget {
    Device(SessionKey),
    Account(u64),
}

impl AdmissionTarget {
    pub fn cid(&self) -> u64 {
        match self {
            Self::Device(key) => key.cid,
            Self::Account(cid) => *cid,
        }
    }

    /// Whether a session of `cid` signed in as `device` (`None` until known) is this target's.
    pub fn covers(&self, cid: Option<u64>, device: Option<DeviceId>) -> bool {
        match self {
            Self::Device(key) => cid == Some(key.cid) && device == Some(key.device),
            Self::Account(target) => cid == Some(*target),
        }
    }

    /// Whether a reservation is held for this target.
    pub(crate) fn reserved<T>(&self, reservations: &HashMap<SessionKey, T>) -> bool {
        match self {
            Self::Device(key) => reservations.contains_key(key),
            Self::Account(cid) => reservations.keys().any(|key| key.cid == *cid),
        }
    }
}

/// Who a server sends to: one device's session (the end of a pair's route, the device that
/// posted a request), every signed-in device of an account (what concerns the account: a
/// registration, a ring, a group's broadcasts), or the account's most recently signed-in
/// device (a group's key material, which one device of a member processes: two would each
/// commit a change to the group's tree).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum DeviceTarget {
    One(SessionKey),
    AllOf(u64),
    Newest(u64),
    /// Every signed-in device of the key's account but the key's own.
    OthersOf(SessionKey),
}

impl DeviceTarget {
    pub(crate) fn cid(&self) -> u64 {
        match self {
            Self::One(key) | Self::OthersOf(key) => key.cid,
            Self::AllOf(cid) | Self::Newest(cid) => *cid,
        }
    }
}

/// Sessions by account, then device. An account has at most `MAX_DEVICES` entries, so each
/// account's devices are a short list.
#[derive(Debug)]
pub(crate) struct SessionMap<V> {
    by_cid: HashMap<u64, Vec<(DeviceId, V)>>,
}

impl<V> Default for SessionMap<V> {
    fn default() -> Self {
        Self {
            by_cid: HashMap::new(),
        }
    }
}

impl<V> SessionMap<V> {
    /// Inserts `value` for `key`, returning the value that device held before. Each account's
    /// devices are kept in the order they were last inserted, newest last.
    pub(crate) fn insert(&mut self, key: SessionKey, value: V) -> Option<V> {
        let devices = self.by_cid.entry(key.cid).or_default();
        let held = devices
            .iter()
            .position(|(device, _)| *device == key.device)
            .map(|at| devices.remove(at).1);
        devices.push((key.device, value));
        held
    }

    pub(crate) fn get(&self, key: &SessionKey) -> Option<&V> {
        self.by_cid
            .get(&key.cid)?
            .iter()
            .find(|(device, _)| *device == key.device)
            .map(|(_, value)| value)
    }

    pub(crate) fn remove(&mut self, key: &SessionKey) -> Option<V> {
        let devices = self.by_cid.get_mut(&key.cid)?;
        let at = devices
            .iter()
            .position(|(device, _)| *device == key.device)?;
        let (_, value) = devices.remove(at);
        if devices.is_empty() {
            let _ = self.by_cid.remove(&key.cid);
        }
        Some(value)
    }

    /// Every device's session of `cid`.
    pub(crate) fn of_cid(&self, cid: u64) -> impl Iterator<Item = (SessionKey, &V)> {
        self.by_cid
            .get(&cid)
            .into_iter()
            .flatten()
            .map(move |(device, value)| (SessionKey::new(cid, *device), value))
    }

    /// The one session a client holds for `cid`; `None` when it holds none, or when this is a
    /// server holding several devices of `cid`, where the caller must name the device.
    pub(crate) fn sole(&self, cid: u64) -> Option<&V> {
        match self.by_cid.get(&cid).map(Vec::as_slice) {
            Some([(_, value)]) => Some(value),
            _ => None,
        }
    }

    /// The sessions `target` names that are live here.
    pub(crate) fn targets(&self, target: DeviceTarget) -> Vec<(SessionKey, &V)> {
        match target {
            DeviceTarget::One(key) => self.get(&key).map(|v| (key, v)).into_iter().collect(),
            DeviceTarget::AllOf(cid) => self.of_cid(cid).collect(),
            DeviceTarget::Newest(cid) => self.of_cid(cid).last().into_iter().collect(),
            DeviceTarget::OthersOf(key) => {
                self.of_cid(key.cid).filter(|(k, _)| *k != key).collect()
            }
        }
    }

    pub(crate) fn contains_cid(&self, cid: u64) -> bool {
        self.by_cid.contains_key(&cid)
    }

    pub(crate) fn values(&self) -> impl Iterator<Item = &V> {
        self.by_cid.values().flatten().map(|(_, value)| value)
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (SessionKey, &V)> {
        self.by_cid.iter().flat_map(|(cid, devices)| {
            devices
                .iter()
                .map(move |(device, value)| (SessionKey::new(*cid, *device), value))
        })
    }
}

#[cfg(test)]
#[path = "session_map_tests.rs"]
mod tests;
