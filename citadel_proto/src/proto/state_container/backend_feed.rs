//! An inbound object's groups on their way to the backend, and the acks that wait on them.
//!
//! A sender opens its next group once half of the current one is acked, and its last ack of a
//! group tells it the group is in. Acked as they were reassembled, groups queued for a store
//! slower than the network without limit, and the sender heard a group was in before any of it
//! was written. Here a transfer's acks leave in the order they were earned, and none leaves
//! before every group ahead of it was handed to the backend's bounded queue. While the store is
//! behind, the acks stop, the sender opens no further group, and its pace is the store's.

use crate::error::NetworkError;
use crate::proto::outbound_primary::OutboundPrimaryStreamSender;
use crate::proto::sealable::Sealable;
use crate::proto::send_with_error_logging;
use citadel_io::tokio::sync::mpsc;
use citadel_io::{error, ErrorCode};
use citadel_user::backend::ObjectGroups;
use futures::future::{select, Either};
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

/// The groups the backend's queue holds besides the one being written: one, so the store does
/// not wait on the network while the network keeps up, and no more.
pub(crate) const BACKEND_QUEUE_GROUPS: usize = 1;

/// The most groups a transfer may hold reassembled and not yet taken by the backend's queue. An
/// honest sender leaves at most two here: one waiting for room, and the one after it, whose acks
/// (and with them the half-way ack that opens a third) wait behind the first. Twice that is a
/// sender ignoring its acks.
pub(crate) const MAX_GROUPS_AWAITING_BACKEND: usize = 4;

enum Fed {
    Group {
        bytes: Vec<u8>,
        then_ack: Option<Sealable>,
    },
    Ack(Sealable),
}

/// Where reassembly puts a transfer's groups and acks, in the order they must leave.
#[derive(Clone)]
pub(crate) struct BackendFeed {
    queue: mpsc::UnboundedSender<Fed>,
    awaiting: Arc<AtomicUsize>,
}

/// Hands a transfer's groups to the backend, and sends each ack once what precedes it is there.
pub(crate) struct BackendFeeder {
    queue: mpsc::UnboundedReceiver<Fed>,
    awaiting: Arc<AtomicUsize>,
    backend: mpsc::Sender<Vec<u8>>,
    acks: OutboundPrimaryStreamSender,
}

/// A feed whose acks leave on `acks`, and the backend's end of it, which holds `capacity` groups.
pub(crate) fn backend_feed(
    acks: OutboundPrimaryStreamSender,
    capacity: usize,
) -> (BackendFeed, BackendFeeder, ObjectGroups) {
    let (queue, queue_rx) = mpsc::unbounded_channel();
    let (backend, groups) = mpsc::channel(capacity);
    let awaiting = Arc::new(AtomicUsize::new(0));
    let feed = BackendFeed {
        queue,
        awaiting: awaiting.clone(),
    };
    let feeder = BackendFeeder {
        queue: queue_rx,
        awaiting,
        backend,
        acks,
    };
    (feed, feeder, groups)
}

impl BackendFeed {
    /// Queues a reassembled group, then `then_ack`, the ack that completes it, when one is due.
    pub(crate) fn group(
        &self,
        bytes: Vec<u8>,
        then_ack: Option<Sealable>,
    ) -> Result<(), NetworkError> {
        if self.awaiting.fetch_add(1, Ordering::AcqRel) >= MAX_GROUPS_AWAITING_BACKEND {
            let _ = self.awaiting.fetch_sub(1, Ordering::AcqRel);
            return Err(error!(
                ErrorCode::FileTransferAheadOfStore,
                MAX_GROUPS_AWAITING_BACKEND
            ));
        }
        self.push(Fed::Group { bytes, then_ack })
    }

    /// Queues an ack, to leave once every group queued before it is with the backend.
    pub(crate) fn ack(&self, ack: Sealable) -> Result<(), NetworkError> {
        self.push(Fed::Ack(ack))
    }

    fn push(&self, fed: Fed) -> Result<(), NetworkError> {
        self.queue
            .send(fed)
            .map_err(|_| NetworkError::generic("The backend no longer takes this object's groups"))
    }
}

impl BackendFeeder {
    /// Runs until the feed closes or the backend stops taking groups. Closing the backend's queue
    /// as it returns tells a backend that reads to the end that the object is whole.
    pub(crate) async fn run(mut self) {
        while let Some(fed) = self.queue.recv().await {
            let ack = match fed {
                Fed::Ack(ack) => Some(ack),
                Fed::Group { bytes, then_ack } => {
                    // A backend that stopped reading has failed, and reports that itself.
                    if self.backend.send(bytes).await.is_err() {
                        return;
                    }
                    let _ = self.awaiting.fetch_sub(1, Ordering::AcqRel);
                    then_ack
                }
            };
            if let Some(ack) = ack {
                send_with_error_logging(&self.acks, ack);
            }
        }
    }
}

/// Awaits `stored` while `feeder` feeds it. A store that is done, or failed, takes nothing more,
/// so the feeding ends with it rather than waiting on a sender with nothing left to send.
pub(crate) async fn store_while_feeding<T>(
    stored: impl Future<Output = T>,
    feeder: BackendFeeder,
) -> T {
    let (stored, feeding) = (Box::pin(stored), Box::pin(feeder.run()));
    match select(stored, feeding).await {
        Either::Left((out, _feeding)) => out,
        Either::Right(((), stored)) => stored.await,
    }
}

#[cfg(test)]
#[path = "backend_feed_tests.rs"]
mod tests;
