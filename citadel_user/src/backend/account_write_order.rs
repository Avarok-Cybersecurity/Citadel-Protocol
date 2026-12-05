//! One write of an account's file at a time.
//!
//! Each write snapshots the whole account and replaces the file with it. Two writes of the same
//! account that overlap can finish in either order, and the file keeps whichever finished last:
//! when that is the older snapshot, a change memory still holds is gone from disk, and the next
//! process to load the account never sees it. Holding the account's turn from the snapshot to the
//! replace makes the file always the latest snapshot taken.

use citadel_io::tokio::sync::{Mutex, OwnedMutexGuard};
use std::collections::HashMap;
use std::sync::Arc;

/// Each account's turn to write its file.
#[derive(Default)]
pub(crate) struct AccountWriteOrder {
    turns: parking_lot::Mutex<HashMap<u64, Arc<Mutex<()>>>>,
}

impl AccountWriteOrder {
    /// Waits for `cid`'s turn; the write holds it until the guard drops.
    pub(crate) async fn turn(&self, cid: u64) -> OwnedMutexGuard<()> {
        let turn = self.turns.lock().entry(cid).or_default().clone();
        turn.lock_owned().await
    }

    /// Forgets `cid`, whose account is gone.
    pub(crate) fn forget(&self, cid: u64) {
        let _ = self.turns.lock().remove(&cid);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use citadel_io::tokio;

    #[tokio::test]
    async fn one_account_waits_for_its_own_turn_only() {
        let order = AccountWriteOrder::default();
        let held = order.turn(1).await;
        let other = tokio::time::timeout(std::time::Duration::from_millis(50), order.turn(2)).await;
        assert!(other.is_ok(), "another account waited on this one's turn");
        let same = tokio::time::timeout(std::time::Duration::from_millis(50), order.turn(1)).await;
        assert!(
            same.is_err(),
            "a second write of the account did not wait its turn"
        );
        drop(held);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), order.turn(1))
                .await
                .is_ok(),
            "the turn was not given back"
        );
    }
}
