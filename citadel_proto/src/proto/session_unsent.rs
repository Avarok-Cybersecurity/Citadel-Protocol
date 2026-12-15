//! What a session's message senders do with work they accepted when it cannot leave the usual way.
//! A sender stopped on purpose sends the requests it took and waits for the writer to put them on
//! the socket (`proto::link::drain`); what cannot leave is reported to the kernel as rejected,
//! never dropped unseen.

use citadel_crypt::ratchets::Ratchet;
use citadel_io::tokio::sync::mpsc::UnboundedReceiver;
use citadel_types::proto::NotRelayed;

use crate::prelude::GroupBroadcast;
use crate::proto::link::drain::DRAIN_DEADLINE;
use crate::proto::misc::platform_ops::PlatformOps;
use crate::proto::node_result::NodeResult;
use crate::proto::outbound_sender::{next_after_close, Receiver, Sender, UnboundedSender};
use crate::proto::send_credit::{RatchetOut, SendCredit};
use crate::proto::session::{CitadelSession, Group, SessionRequest, UserMessage};
use crate::proto::session_send::{
    extract_ticket_and_payload, reject_pending_message, send_ratchet_message,
};
use crate::proto::state_container::VirtualConnectionType;
use citadel_io::time::Instant;
use std::sync::Arc;

/// Sends every request `requests` still holds once the session was stopped on purpose, and every
/// one its feed still hands over, then waits for the stream's writer to flush them, all within one
/// [`DRAIN_DEADLINE`]. A message that cannot leave,
/// or whose flush is not confirmed in time, is reported to the kernel as rejected: a stopping node
/// reads its kernel's events until its sessions have drained (`proto::node`), so the report is
/// seen. A group message is reported on its group's channel, as before.
pub(super) async fn drain_after_stop<R: Ratchet, T: PlatformOps>(
    session: &CitadelSession<R, T>,
    v_conn: VirtualConnectionType,
    requests: &mut Receiver<SessionRequest>,
) {
    let kernel_tx = &session.kernel_tx;
    let deadline = Instant::now() + DRAIN_DEADLINE;
    let left = || deadline.saturating_duration_since(Instant::now());
    let mut unconfirmed = Vec::new();
    loop {
        let next = match citadel_io::time::timeout(left(), next_after_close(requests)).await {
            Ok(next) => next,
            // The feed did not end in time: refuse more, and take only what it already holds.
            Err(_) => {
                citadel_logging::warn!(target: "citadel", "The feed of {v_conn} did not end within the drain's deadline");
                requests.close();
                next_after_close(requests).await
            }
        };
        let Some(request) = next else { break };
        match request {
            SessionRequest::SendMessage(message) => {
                let pending = extract_ticket_and_payload(&message);
                let state_container = inner_state!(session.state_container);
                match send_ratchet_message(session, &state_container, message, v_conn) {
                    Ok(()) => unconfirmed.extend(pending),
                    Err((err, ticket, payload)) => {
                        citadel_logging::warn!(target: "citadel", "A request {v_conn} accepted could not be sent after the stop: {err:?}");
                        if let Some(ticket) = ticket {
                            reject_pending_message(kernel_tx, ticket, payload.as_ref())
                        }
                    }
                }
            }
            SessionRequest::Group(Group {
                broadcast: GroupBroadcast::Message { key, id, .. },
                ..
            }) => inner_state!(session.state_container).report_group_message_not_delivered(
                key,
                id,
                NotRelayed::SessionEnded,
            ),
            SessionRequest::Group(_) => {}
        }
    }
    citadel_logging::debug!(target: "citadel", "{} accepted message(s) for {v_conn} sent after the stop", unconfirmed.len());
    if unconfirmed.is_empty() {
        return;
    }
    let stream = inner_state!(session.state_container)
        .get_preferred_stream(v_conn.get_target_cid())
        .cloned();
    let flushed = match stream {
        Some(stream) => citadel_io::time::timeout(left(), stream.flushed())
            .await
            .unwrap_or(false),
        None => false,
    };
    if !flushed {
        citadel_logging::warn!(target: "citadel", "{} message(s) for {v_conn} were not confirmed on the wire within the drain's deadline; reported rejected", unconfirmed.len());
        for (ticket, payload) in unconfirmed {
            reject_pending_message(kernel_tx, ticket, Some(&payload));
        }
    }
}

struct CloseOnDrop(Arc<SendCredit>);

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        self.0.close();
    }
}

/// Who feeds a session's message sender, which decides how a stop ends the feed.
pub(crate) enum Feed {
    /// A connection's hop from its ratchet manager ([`forward_to_sender`]): on a stop it hands
    /// over what it holds, then ends, so the sender takes everything up to that end. Its messages
    /// were charged against the connection's credit, returned as each reaches the stream.
    HandsOverOnStop(Arc<SendCredit>),
    /// A channel a caller holds (a group channel), which may outlive the stop: closed at once.
    HeldByCaller,
}

impl Feed {
    /// A message of `weight` bytes from this feed has reached the stream, or never will.
    pub(crate) fn release(&self, weight: usize) {
        if let Feed::HandsOverOnStop(credit) = self {
            credit.release(weight);
        }
    }
}

/// What a session's message sender does as it ends. Stopped on purpose, it sends what it was
/// handed (see [`drain_after_stop`]); otherwise its session is gone and nothing would leave.
pub(crate) async fn stop_sender<R: Ratchet, T: PlatformOps>(
    session: &CitadelSession<R, T>,
    feed: &Feed,
    v_conn: VirtualConnectionType,
    requests: &mut Receiver<SessionRequest>,
    on_purpose: bool,
) {
    if !on_purpose {
        return;
    }
    // A caller's channel is closed first, so nothing lands after the drain
    // and goes unanswered: a later send fails, and is reported undelivered.
    // A hop hands over what it holds, then ends the feed itself.
    if matches!(feed, Feed::HeldByCaller) {
        requests.close();
    }
    // No answer will come now: a sender waiting for a place is refused.
    session.group_send_window.close();
    drain_after_stop(session, v_conn, requests).await;
}

/// The hop from a connection's ratchet manager to its message sender. A message the ratchet
/// manager passed on was accepted by a send, so on a deliberate stop the hop stops taking new
/// ones, hands over the ones it holds, and ends. What the sender refuses is reported rejected.
pub(crate) async fn forward_to_sender<R: Ratchet>(
    mut from_ratchet: UnboundedReceiver<RatchetOut>,
    to_sender: Sender<SessionRequest>,
    mut stopper: citadel_io::tokio::sync::broadcast::Receiver<()>,
    kernel_tx: UnboundedSender<NodeResult<R>>,
    v_conn: VirtualConnectionType,
    credit: Arc<SendCredit>,
) {
    // However the hop ends, a send waiting for credit, and every later one, fails.
    let _closes = CloseOnDrop(credit);
    let mut stopped = false;
    loop {
        let message = if stopped {
            match from_ratchet.try_recv() {
                Ok(message) => message,
                Err(_) => break,
            }
        } else {
            citadel_io::tokio::select! {
                // A closed stopper means the session is gone: stopped all the same.
                _ = stopper.recv() => {
                    stopped = true;
                    from_ratchet.close();
                    continue;
                }
                next = from_ratchet.recv() => match next {
                    Some(message) => message,
                    None => break,
                },
            }
        };
        if let Err(err) = to_sender.send(SessionRequest::SendMessage(message)).await {
            citadel_logging::error!(target: "citadel", "Sender for {v_conn} stopped; reporting what it had not taken");
            reject_unsent(&kernel_tx, err.0, &mut from_ratchet);
            break;
        }
    }
    citadel_logging::warn!(target: "citadel", "Outbound ratchet task for {v_conn} ended");
}

/// Reports `first`, and every message still waiting behind it in `waiting`, as rejected: the
/// sender they were bound for has stopped, and a send already accepted each of them.
pub(crate) fn reject_unsent<R: Ratchet>(
    kernel_tx: &UnboundedSender<NodeResult<R>>,
    first: SessionRequest,
    waiting: &mut UnboundedReceiver<RatchetOut>,
) {
    let first = match first {
        SessionRequest::SendMessage(message) => Some(message),
        SessionRequest::Group(_) => None,
    };
    let rest = std::iter::from_fn(|| waiting.try_recv().ok());
    for (ticket, payload) in first
        .into_iter()
        .chain(rest)
        .filter_map(|message| extract_ticket_and_payload(&message))
    {
        reject_pending_message(kernel_tx, ticket, Some(&payload));
    }
}

/// Where a messenger hands back the messages its queue still held when it halted: each is
/// reported as rejected, since a send accepted it and it never left.
pub(crate) fn report_handed_back<R: Ratchet>(
    kernel_tx: UnboundedSender<NodeResult<R>>,
) -> citadel_io::tokio::sync::mpsc::UnboundedSender<UserMessage> {
    let (handed_back, mut unsent) = citadel_io::tokio::sync::mpsc::unbounded_channel();
    spawn!(async move {
        while let Some(UserMessage { ticket, packet, .. }) = unsent.recv().await {
            reject_pending_message(&kernel_tx, ticket, Some(&packet));
        }
    });
    handed_back
}
