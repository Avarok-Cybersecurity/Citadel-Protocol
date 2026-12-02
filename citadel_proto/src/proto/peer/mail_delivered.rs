//! A client's guarantee that mail its server hands over again reaches its application at most
//! once while this process runs.
//!
//! A server removes exactly the mail a confirmed login carried (`mailbox::acknowledge`), so a
//! signal comes again only in the login right after one whose confirmation never arrived, and
//! that login carries all of it again. Remembering the previous delivery per account is therefore
//! enough. It is kept per node, not per session, because the repeat arrives on a new session. A
//! process that restarts gets the repeat delivered: an application that keeps state across its
//! own restarts must treat mail as at-least-once.

use crate::proto::peer::peer_layer::PeerSignal;
use citadel_user::serialization::SyncIO;
use sha3::{Digest, Sha3_256};
use std::collections::HashMap;

/// A delivery, as the number of times each distinct signal (by digest) occurs in it.
type Delivery = HashMap<[u8; 32], usize>;

/// A signal's identity across deliveries. One that cannot be encoded has none, and is delivered.
fn digest(signal: &PeerSignal) -> Option<[u8; 32]> {
    let bytes = signal.serialize_to_vector().ok()?;
    Some(Sha3_256::digest(bytes).into())
}

/// The previous delivery, per local account.
#[derive(Default, Debug)]
pub struct MailDelivered {
    last: HashMap<u64, Delivery>,
}

impl MailDelivered {
    /// What of `delivery` to `cid` is new; `delivery` becomes the previous one.
    pub(crate) fn first_time(&mut self, cid: u64, delivery: Vec<PeerSignal>) -> Vec<PeerSignal> {
        let mut previous = self.last.remove(&cid).unwrap_or_default();
        let mut this = Delivery::new();
        let mut fresh = Vec::with_capacity(delivery.len());
        for signal in delivery {
            let Some(id) = digest(&signal) else {
                fresh.push(signal);
                continue;
            };
            *this.entry(id).or_default() += 1;
            match previous.get_mut(&id) {
                Some(seen) if *seen > 0 => *seen -= 1,
                _ => fresh.push(signal),
            }
        }
        let _ = self.last.insert(cid, this);
        fresh
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
#[path = "mail_delivered_tests.rs"]
mod tests;
