//! A stream's writer on its own task, so writing and reading use two cores.
//!
//! [`super::swap`] ran the writer in the same task as the reader and every packet handler: on a
//! multi-threaded runtime, sealing, decrypting and both socket directions of a session shared one
//! core (proto report #9, bulk report F7). Here the writer runs on a task of its own.
//!
//! The outbound queue outlives the stream: whatever is still queued when a stream ends goes out
//! over the next one. So the task takes the queue's receiver and gives it back when it ends,
//! whether it ends by itself or is [stopped](WriterTask::stop). Stopping is the old "drop the
//! writer future": the write in progress is abandoned at its next await, exactly as dropping the
//! future abandoned it, and the receiver returns to the session.
//!
//! Ordering is unchanged: one writer drains one FIFO queue onto one stream, as before. Only which
//! core runs it changes.

use crate::proto::link::journal::WriterJournal;
use crate::proto::misc::panic_future::OwnedTask;
use crate::proto::misc::platform_ops::PlatformOps;
use crate::proto::misc::PrimaryStreamWriter;
use crate::proto::outbound_sender::OutboundPrimaryStreamReceiver;
use crate::proto::packet::HeaderObfuscator;
use crate::proto::session::CitadelSession;
use crate::proto::traffic::meter::StreamMeter;
use citadel_crypt::ratchets::Ratchet;
use citadel_io::tokio::sync::{mpsc, oneshot};
use citadel_io::NetworkError;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

/// What the task hands back: the queue, and how the writer ended (`None`: it was stopped).
type Ended = (
    OutboundPrimaryStreamReceiver,
    Option<Result<(), NetworkError>>,
);

/// A stream's writer, running on its own task. Resolves when the writer ends by itself.
pub(crate) struct WriterTask<'a> {
    slot: &'a mut OutboundPrimaryStreamReceiver,
    task: Option<OwnedTask<Ended>>,
    stop: Option<oneshot::Sender<()>>,
}

impl<'a> WriterTask<'a> {
    /// Takes the queue out of `slot` and starts writing it to `writer`.
    pub(crate) fn spawn<R: Ratchet, T: PlatformOps>(
        slot: &'a mut OutboundPrimaryStreamReceiver,
        writer: PrimaryStreamWriter<T::Stream>,
        obfuscator: HeaderObfuscator,
        meter: StreamMeter,
        journal: Option<WriterJournal>,
    ) -> Self {
        let mut outbound = std::mem::replace(slot, closed_queue());
        let (stop, stopped) = oneshot::channel::<()>();
        let task = spawn_handle!(async move {
            let ended = {
                let write = CitadelSession::<R, T>::write_outbound(
                    &mut outbound,
                    writer,
                    obfuscator,
                    meter,
                    journal,
                );
                citadel_io::tokio::select! {
                    biased;
                    _ = stopped => None,
                    res = write => Some(res),
                }
            };
            (outbound, ended)
        });
        Self {
            slot,
            task: Some(task),
            stop: Some(stop),
        }
    }

    /// Stops the writer, abandoning the write in progress, and gives the queue back.
    pub(crate) async fn stop(&mut self) {
        let _ = self.stop.take().map(|stop| stop.send(()));
        if let Some(task) = self.task.take() {
            let (outbound, _) = Self::joined(task.await);
            *self.slot = outbound;
        }
    }

    fn joined(joined: Result<Ended, citadel_io::tokio::task::JoinError>) -> Ended {
        match joined {
            Ok(ended) => ended,
            Err(err) if err.is_panic() => std::panic::resume_unwind(err.into_panic()),
            Err(err) => (
                closed_queue(),
                Some(Err(NetworkError::msg(format!(
                    "the writer task ended: {err}"
                )))),
            ),
        }
    }
}

impl Future for WriterTask<'_> {
    type Output = Result<(), NetworkError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let Some(task) = self.task.as_mut() else {
            return Poll::Pending;
        };
        let joined = std::task::ready!(Pin::new(task).poll(cx));
        self.task = None;
        let (outbound, ended) = Self::joined(joined);
        *self.slot = outbound;
        Poll::Ready(ended.unwrap_or(Ok(())))
    }
}

/// A queue with nothing in it and no sender, held in the session's slot while the task has the
/// real one.
fn closed_queue() -> OutboundPrimaryStreamReceiver {
    OutboundPrimaryStreamReceiver::from(mpsc::unbounded_channel().1)
}
