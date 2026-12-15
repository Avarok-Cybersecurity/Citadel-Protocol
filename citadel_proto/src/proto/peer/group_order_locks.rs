//! Each group's order behind a lock of its own.
//!
//! The order of a group (`group_sequencer`) is all a broadcast's positioning, mailing and sending
//! must hold still, and a member's backlog replay must not be overtaken within that group. One
//! lock for every group made each group wait on every other's storage writes and fan-out, so a
//! server relayed one group message at a time whatever the number of groups. Each group now has
//! its own: the in-group order holds as before, and groups proceed in parallel. No path holds
//! two groups' locks at once.

use crate::proto::peer::group_sequencer::GroupOrderBook;
use citadel_io::tokio::sync::{Mutex, OwnedMutexGuard};
use citadel_types::proto::MessageGroupKey;
use std::collections::HashMap;
use std::sync::Arc;

/// One [`GroupOrderBook`] per group, each holding that group's order alone.
#[derive(Default)]
pub(crate) struct GroupOrderLocks {
    books: citadel_io::Mutex<HashMap<MessageGroupKey, Arc<Mutex<GroupOrderBook>>>>,
}

impl GroupOrderLocks {
    /// Waits for `key`'s order: held, no other broadcast of that group is positioned or sent, and
    /// no backlog of it is replayed.
    pub(crate) async fn lock(&self, key: MessageGroupKey) -> OwnedMutexGuard<GroupOrderBook> {
        let book = self.books.lock().entry(key).or_default().clone();
        book.lock_owned().await
    }
}

#[cfg(test)]
mod tests {
    use super::GroupOrderLocks;
    use citadel_types::proto::MessageGroupKey;
    use futures::FutureExt;

    fn key(mgid: u128) -> MessageGroupKey {
        MessageGroupKey { cid: 1, mgid }
    }

    #[citadel_io::tokio::test]
    async fn a_group_held_does_not_hold_another() {
        let locks = GroupOrderLocks::default();
        let _first = locks.lock(key(1)).await;
        assert!(
            locks.lock(key(2)).now_or_never().is_some(),
            "a broadcast of one group waited on another group's"
        );
    }

    #[citadel_io::tokio::test]
    async fn a_group_held_holds_its_next_broadcast() {
        let locks = GroupOrderLocks::default();
        let first = locks.lock(key(1)).await;
        let mut next = Box::pin(locks.lock(key(1)));
        assert!(
            (&mut next).now_or_never().is_none(),
            "the group's order was not held"
        );
        drop(first);
        assert!(next.now_or_never().is_some());
    }
}
