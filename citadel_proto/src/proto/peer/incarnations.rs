//! Which sessions of each account are live, by device: the peer layer's record of
//! "current" (see `SharedInner::admitted`).
//!
//! A CID is permanent, so a device signing in again is admitted under the same CID while its
//! replaced session's shutdown still has to run; that shutdown acts on the account's state only
//! while its session is still live. Several devices of one account are live at once, and the
//! account's peer-layer state outlives each of them until the last one ends.

use crate::proto::packet_processor::includes::Instant;
use citadel_user::device_cert::DeviceId;
use std::collections::HashMap;

#[derive(Default, Debug)]
pub(crate) struct Incarnations {
    by_cid: HashMap<u64, Vec<(DeviceId, Instant)>>,
}

impl Incarnations {
    /// `incarnation` is now `device`'s session of `cid`, replacing that device's previous one.
    pub(crate) fn admit(&mut self, cid: u64, device: DeviceId, incarnation: Instant) {
        let live = self.by_cid.entry(cid).or_default();
        live.retain(|(held, _)| *held != device);
        live.push((device, incarnation));
    }

    /// `incarnation`'s shutdown is over.
    pub(crate) fn retire(&mut self, cid: u64, incarnation: Instant) {
        if let Some(live) = self.by_cid.get_mut(&cid) {
            live.retain(|(_, held)| *held != incarnation);
            if live.is_empty() {
                let _ = self.by_cid.remove(&cid);
            }
        }
    }

    /// Whether `incarnation` is one of `cid`'s live sessions.
    pub(crate) fn is_current(&self, cid: u64, incarnation: Instant) -> bool {
        self.by_cid
            .get(&cid)
            .is_some_and(|live| live.iter().any(|(_, held)| *held == incarnation))
    }

    /// Whether `cid` has a live session other than `incarnation`.
    pub(crate) fn others_live(&self, cid: u64, incarnation: Instant) -> bool {
        self.by_cid
            .get(&cid)
            .is_some_and(|live| live.iter().any(|(_, held)| *held != incarnation))
    }

    /// `cid`'s most recently admitted live session.
    pub(crate) fn newest(&self, cid: u64) -> Option<Instant> {
        self.by_cid.get(&cid)?.iter().map(|(_, held)| *held).max()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::packet_processor::includes::Duration;

    const A: DeviceId = [1; 16];
    const B: DeviceId = [2; 16];

    #[test]
    fn two_devices_are_both_current_and_neither_is_the_last() {
        let (t0, t1) = (Instant::now(), Instant::now() + Duration::from_millis(1));
        let mut live = Incarnations::default();
        live.admit(7, A, t0);
        live.admit(7, B, t1);
        assert!(live.is_current(7, t0) && live.is_current(7, t1));
        assert!(live.others_live(7, t0) && live.others_live(7, t1));
        assert_eq!(live.newest(7), Some(t1));
        live.retire(7, t1);
        assert!(live.is_current(7, t0));
        assert!(!live.others_live(7, t0));
    }

    #[test]
    fn a_device_signing_in_again_replaces_only_its_own_session() {
        let (t0, t1, t2) = (
            Instant::now(),
            Instant::now() + Duration::from_millis(1),
            Instant::now() + Duration::from_millis(2),
        );
        let mut live = Incarnations::default();
        live.admit(7, A, t0);
        live.admit(7, B, t1);
        live.admit(7, A, t2);
        assert!(
            !live.is_current(7, t0),
            "A's replaced session is no longer current"
        );
        assert!(live.is_current(7, t1) && live.is_current(7, t2));
        live.retire(7, t0);
        assert!(live.is_current(7, t1) && live.is_current(7, t2));
    }

    #[test]
    fn retiring_the_last_session_forgets_the_account() {
        let t0 = Instant::now();
        let mut live = Incarnations::default();
        live.admit(7, A, t0);
        live.retire(7, t0);
        assert!(!live.is_current(7, t0));
        assert_eq!(live.newest(7), None);
    }
}
