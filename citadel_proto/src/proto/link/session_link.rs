//! A session's side of the C2S stream swap (`super::swap`): where a server's reattach hands it a
//! new stream, how a client dials one, and the journal both ends resume from.

use super::journal::LinkLedger;
use super::reattach::heal::HealDial;
use crate::proto::misc::dual_rwlock::DualRwLock;
use crate::proto::misc::platform_ops::PlatformOps;
use citadel_io::tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};
use citadel_io::tokio::sync::Notify;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// A session's side of the swap: where a server's reattach hands it a new stream, how a client
/// dials one, and the attempt counter every reattach proof binds.
pub(crate) struct SessionLink<T: PlatformOps> {
    swaps: UnboundedSender<T::Stream>,
    incoming: DualRwLock<Option<UnboundedReceiver<T::Stream>>>,
    attempts: AtomicU64,
    /// Client side: how the server was dialled, to dial it again the same way.
    dial: Option<HealDial>,
    /// Ends the stream the session runs on as though it dropped ([`SessionLink::repath`]).
    pub(super) repath: Notify,
    /// A managed session's journal and count (`super::journal`); `None` on a legacy node.
    ledger: Option<Arc<LinkLedger>>,
}

impl<T: PlatformOps> SessionLink<T> {
    pub(crate) fn new(dial: Option<HealDial>, ledger: Option<LinkLedger>) -> Self {
        let (swaps, incoming) = unbounded_channel();
        Self {
            swaps,
            incoming: DualRwLock::from(Some(incoming)),
            attempts: AtomicU64::new(0),
            dial,
            repath: Notify::new(),
            ledger: ledger.map(Arc::new),
        }
    }

    pub(crate) fn ledger(&self) -> Option<&LinkLedger> {
        self.ledger.as_deref()
    }

    /// The ledger, for a writer that runs on its own task.
    pub(crate) fn ledger_handle(&self) -> Option<Arc<LinkLedger>> {
        self.ledger.clone()
    }

    /// Server side: hands the session the stream its client reattached over. `false` once the
    /// session no longer runs.
    pub(crate) fn offer(&self, stream: T::Stream) -> bool {
        self.swaps.send(stream).is_ok()
    }

    /// The next attempt number a reattach proof binds: strictly increasing for the session.
    pub(crate) fn next_attempt(&self) -> u64 {
        self.attempts.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Ends the stream the session runs on now, as a dropped one ends: for a path found dead that
    /// neither end has heard end. A session between streams (healing) has none to end.
    pub(crate) fn repath(&self) {
        self.repath.notify_waiters();
    }

    pub(crate) fn dial(&self) -> Option<&HealDial> {
        self.dial.as_ref()
    }

    pub(super) fn take_incoming(&self) -> Option<UnboundedReceiver<T::Stream>> {
        inner_mut!(self.incoming).take()
    }
}
