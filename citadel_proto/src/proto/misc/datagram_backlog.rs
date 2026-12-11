//! How many datagrams wait for the transport, and a way to wait until few do.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use citadel_io::tokio::sync::Notify;
use citadel_io::{error, ErrorCode, NetworkError};

/// Datagrams that may wait while the transport still counts as having room.
const FEW: usize = 2;

#[derive(Default)]
pub(crate) struct DatagramBacklog {
    waiting: AtomicUsize,
    ended: AtomicBool,
    changed: Notify,
}

impl DatagramBacklog {
    pub(crate) fn added(&self) {
        self.waiting.fetch_add(1, Ordering::AcqRel);
    }

    /// `count` datagrams are no longer waiting: sent, or given up on.
    pub(crate) fn done(&self, count: usize) {
        self.waiting.fetch_sub(count, Ordering::AcqRel);
        self.changed.notify_waiters();
    }

    /// Returns once fewer than [`FEW`] wait; fails once nothing will send them.
    pub(crate) async fn room(&self) -> Result<(), NetworkError> {
        loop {
            let changed = self.changed.notified();
            if self.ended.load(Ordering::Acquire) {
                return Err(error!(ErrorCode::UdpSinkRecvFailed));
            }
            if self.waiting.load(Ordering::Acquire) < FEW {
                return Ok(());
            }
            changed.await;
        }
    }
}

/// Held by the task that sends them: whoever waits for room is told when it ends.
pub(crate) struct SendsDatagrams(pub(crate) std::sync::Arc<DatagramBacklog>);

impl Drop for SendsDatagrams {
    fn drop(&mut self) {
        self.0.ended.store(true, Ordering::Release);
        self.0.changed.notify_waiters();
    }
}
