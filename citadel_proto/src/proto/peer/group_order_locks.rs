//! Each group's order behind a lock of its own.
//!
//! The order of a group (`group_sequencer`) is all a broadcast's positioning, mailing and sending
//! must hold still, and a member's backlog replay must not be overtaken within that group. One
//! lock for every group made each group wait on every other's storage writes and fan-out, so a
//! server relayed one group message at a time whatever the number of groups. Each group now has
//! its own: the in-group order holds as before, and groups proceed in parallel. No path holds
//! two groups' locks at once.
//!
//! An entry outlives its use only while it is worth keeping. When a group ends, [`prune`] drops
//! every entry nobody holds or waits on whose group has ended or whose book holds nothing; an
//! entry still in use stays, and goes at a later prune. A live group's loaded order stays: it is
//! the head within its reserved block and the ids a retry is recognised by, which no store holds.
//!
//! [`prune`]: GroupOrderLocks::prune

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

    /// Drops the entries nobody holds or waits on whose group `ended`, or whose book is empty.
    ///
    /// Safe against every holder and waiter: each reaches a book only through [`Self::lock`],
    /// which clones the book's `Arc` under the map's lock, and holds that clone (in its guard, or
    /// in the future waiting for one) until it is done. Under the same lock, a count of one is
    /// therefore the map's own reference, and no one can take another before the entry is gone; a
    /// later `lock` makes a fresh book, which [`super::group_position`] reloads from the store.
    pub(crate) fn prune(&self, ended: impl Fn(&MessageGroupKey) -> bool) {
        self.books.lock().retain(|key, book| {
            if Arc::strong_count(book) > 1 {
                return true;
            }
            let empty = book.try_lock().is_ok_and(|book| book.groups.is_empty());
            !(ended(key) || empty)
        });
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.books.lock().len()
    }
}

#[cfg(test)]
mod tests {
    use super::GroupOrderLocks;
    use crate::proto::peer::group_sequencer::GroupOrder;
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

    #[citadel_io::tokio::test]
    async fn an_ended_or_empty_group_is_pruned_and_a_live_order_is_kept() {
        let locks = GroupOrderLocks::default();
        drop(locks.lock(key(1)).await);
        drop(locks.lock(key(2)).await);
        locks
            .lock(key(3))
            .await
            .groups
            .insert(key(3), GroupOrder::default());
        locks
            .lock(key(4))
            .await
            .groups
            .insert(key(4), GroupOrder::default());

        // 1 is empty; 4 has ended; 3 is live with its order loaded.
        locks.prune(|k| *k == key(4));
        assert_eq!(locks.len(), 1, "only the live group's loaded order stays");
        assert!(locks.lock(key(3)).await.groups.contains_key(&key(3)));
    }

    #[citadel_io::tokio::test]
    async fn a_held_or_awaited_lock_is_never_pruned() {
        let locks = GroupOrderLocks::default();
        let held = locks.lock(key(1)).await;
        let mut waiting = Box::pin(locks.lock(key(1)));
        assert!((&mut waiting).now_or_never().is_none());

        locks.prune(|_| true);
        assert_eq!(locks.len(), 1, "a lock in use was pruned");
        // Had the entry gone, this would make a second lock for the group and get it at once.
        assert!(
            locks.lock(key(1)).now_or_never().is_none(),
            "a broadcast got the group's order while another held it"
        );

        drop(held);
        let next = waiting.now_or_never().expect("the waiter gets the lock");
        drop(next);
        locks.prune(|_| true);
        assert_eq!(locks.len(), 0, "a lock nobody uses any more stayed");
    }
}
