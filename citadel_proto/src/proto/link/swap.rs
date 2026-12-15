//! The C2S stream swap: a session outlives the stream it runs on.
//!
//! [`run_links`] runs a session over one stream at a time. When the stream ends without the session
//! being ended on purpose, a managed node holds the session instead of ending it: a server waits
//! up to its `reattach_grace` for its client to reattach ([`super::reattach::serve`]), a client
//! heals the path itself ([`super::reattach::heal`]). Either way the session, its ratchet and the
//! packets queued behind the old stream carry on over the next stream. Only when no stream comes
//! does the session end, as it always did when its stream ended.

use super::journal::{LinkLedger, StreamJournal};
use super::reattach::frame::Preface;
use super::reattach::heal::client_heal;
pub(crate) use super::session_link::SessionLink;
use super::writer_task::WriterTask;
use crate::constants::{protocol_version_at_least, LINK_JOURNAL_SINCE};
use crate::proto::link::drain::DRAIN_DEADLINE;
use crate::proto::link::ManagedLinks;
use crate::proto::misc;
use crate::proto::misc::platform_ops::PlatformOps;
use crate::proto::outbound_sender::OutboundPrimaryStreamReceiver;
use crate::proto::packet::HeaderObfuscator;
use crate::proto::session::{CitadelSession, SessionEnd, SessionState};
use crate::proto::session_resume::ResumeToken;
use crate::proto::traffic::meter::StreamMeter;
use citadel_crypt::ratchets::Ratchet;
use citadel_io::tokio::sync::broadcast;
use citadel_io::tokio::sync::mpsc::UnboundedReceiver;
use citadel_io::NetworkError;
use citadel_wire::exports::Connection;
use futures::StreamExt;

/// Why a session may be held rather than ended when its stream ends.
pub(crate) enum Hold {
    /// Server: wait for the client's reattach.
    Server {
        links: ManagedLinks,
        cid: u64,
        token: ResumeToken,
    },
    /// Client: heal the path.
    Client {
        links: ManagedLinks,
        cid: u64,
        token: ResumeToken,
    },
}

/// Whether `session`, its stream gone, is held: only a connected session of a managed node whose
/// session was issued a resume token, and only between two ends that journal what they send
/// (`LINK_JOURNAL_SINCE`), so the session it keeps has lost no frame. A session ending on purpose
/// is never held.
pub(crate) fn hold_for<R: Ratchet, T: PlatformOps>(session: &CitadelSession<R, T>) -> Option<Hold> {
    let links = session.session_manager.link_mode().managed()?.clone();
    if session.state.get() != SessionState::Connected {
        return None;
    }
    let peer_version = inner_state!(session.state_container).adjacent_protocol_version;
    let journals = session.link.ledger().is_some_and(LinkLedger::is_on);
    if !journals || !protocol_version_at_least(peer_version, LINK_JOURNAL_SINCE) {
        return None;
    }
    let cid = session.session_cid.get()?;
    if session.is_server {
        let token = session.resume.get().issued()?;
        return Some(Hold::Server { links, cid, token });
    }
    session.link.dial()?;
    let token = session.session_manager.resume_token(cid)?;
    Some(Hold::Client { links, cid, token })
}

/// How one stream's run ended.
enum Ended<S> {
    Deliberate(Result<(), NetworkError>),
    /// The session closed its outbound queue.
    Finished,
    Stream(Result<(), NetworkError>),
    /// A reattach took the session over from a stream the server still thought alive.
    Displaced(S),
    /// A reattached stream could not send again what the other end lacks: the session ends.
    Unresumable(NetworkError),
}

/// Runs `session` over `stream`, then over each stream that replaces it, until one ends with no
/// successor. `preface` is a first frame already read from `stream`, to be read again first.
pub(crate) async fn run_links<R: Ratchet, T: PlatformOps>(
    session: CitadelSession<R, T>,
    stream: T::Stream,
    preface: Option<Preface>,
    mut outbound: OutboundPrimaryStreamReceiver,
    meter: StreamMeter,
    mut stopper: broadcast::Receiver<()>,
) -> Result<SessionEnd, NetworkError> {
    let mut incoming = session.link.take_incoming();
    let mut next = (stream, preface);
    loop {
        let (stream, preface) = next;
        let ended = run_one(
            &session,
            stream,
            preface,
            &mut outbound,
            &meter,
            &mut stopper,
            &mut incoming,
        )
        .await;
        let res = match ended {
            Ended::Deliberate(res) => return res.map(|_| SessionEnd::Deliberate),
            Ended::Finished => return Ok(SessionEnd::Stream),
            Ended::Displaced(stream) => {
                log::info!(target: "citadel", "C2S session {:?} moved to a reattached stream", session.session_cid.get());
                next = (stream, None);
                continue;
            }
            Ended::Unresumable(err) => return Err(err),
            Ended::Stream(res) => res,
        };
        let healed = match hold_for(&session) {
            Some(Hold::Server { links, cid, token }) => {
                super::reattach::serve::server_hold(
                    &session,
                    &links,
                    cid,
                    token,
                    &mut incoming,
                    &mut stopper,
                )
                .await
            }
            Some(Hold::Client { links, cid, token }) => {
                client_heal(&session, &links, cid, token, &mut stopper).await
            }
            None => None,
        };
        match healed {
            Some(stream) => next = (stream, None),
            None => return res.map(|_| SessionEnd::Stream),
        }
    }
}

async fn run_one<R: Ratchet, T: PlatformOps>(
    session: &CitadelSession<R, T>,
    mut stream: T::Stream,
    preface: Option<Preface>,
    outbound: &mut OutboundPrimaryStreamReceiver,
    meter: &StreamMeter,
    stopper: &mut broadcast::Receiver<()>,
    incoming: &mut Option<UnboundedReceiver<T::Stream>>,
) -> Ended<T::Stream> {
    if let Some(quic) =
        T::take_p2p_connection(&mut stream).and_then(|c| c.downcast::<Connection>().ok())
    {
        *inner_mut!(session.primary_stream_quic_conn) = Some(*quic);
    }
    *inner_mut!(session.ws_pinger) = T::ws_pinger(&stream);
    // Until it closes, the node's stop waits on this stream (`OutboundDrain::stream`).
    let _open = session.outbound_drain.stream();
    let (writer, mut reader) = misc::safe_split_stream(stream);
    let first = match preface {
        Some(Preface::Frame(frame)) => Some(frame),
        Some(Preface::Prefix(prefix)) => {
            reader.read_buffer_mut().extend_from_slice(&prefix);
            None
        }
        None => None,
    };
    let reader = futures::stream::iter(first.map(Ok)).chain(reader);
    let obfuscator = HeaderObfuscator::new(session.is_server, session.header_obfuscator_settings);
    let mut journal = match StreamJournal::start(session) {
        Ok(journal) => journal,
        Err(err) => return Ended::Unresumable(err),
    };
    // On its own task (`writer_task`); stopped, not dropped, so the queue comes back for the
    // next stream.
    let mut writer = WriterTask::spawn::<R, T>(
        outbound,
        writer,
        obfuscator.clone(),
        meter.clone(),
        journal.writer(),
    );
    let reader = CitadelSession::execute_inbound_stream(
        reader,
        session.clone(),
        None,
        obfuscator,
        meter.clone(),
        journal.generation,
    );
    citadel_io::tokio::pin!(reader);
    let repath = session.link.repath.notified();
    let displaced = async {
        match incoming.as_mut() {
            Some(incoming) => incoming.recv().await,
            None => std::future::pending().await,
        }
    };
    // Which half ended the run, not merely that one did: a refused registration and a hang-up
    // both end `Ok(())`, and only one may reach the caller as an error. Biased, writer first and
    // reader last. A writer that ends cleanly had its queue closed by the session, which has
    // nothing left to hold. Every arm but the writer's stops it before the run ends, which hands
    // the queue back.
    let ended = citadel_io::tokio::select! {
        biased;
        res = &mut writer => match res {
            // Every queued frame is out and this side has ended (FIN): read on until the peer
            // closes too, so this end is not reset with its bytes unread (see the stop below).
            Ok(()) => {
                if citadel_io::time::timeout(DRAIN_DEADLINE, &mut reader).await.is_err() {
                    log::warn!(target: "citadel", "The peer did not close within the drain's deadline");
                }
                Ended::Finished
            }
            // A peer that closed after its last send breaks the pipe for what this end writes,
            // yet what it sent is still to be read: the reader takes it before the stream goes.
            Err(err) => {
                let _ = citadel_io::time::timeout(DRAIN_DEADLINE, &mut reader).await;
                Ended::Stream(Err(err))
            }
        },
        res = stopper.recv() => {
            // Stopped on purpose: the writer stays up while the senders send what they had
            // accepted and it has flushed all of it, within the drain's deadline (`link::drain`).
            let deadline = citadel_io::time::Instant::now() + DRAIN_DEADLINE;
            let stream = session.to_primary_stream.clone();
            citadel_io::tokio::select! {
                biased;
                _ = &mut writer => {}
                _ = session.outbound_drain.flushed(stream) => {}
            }
            // Closed, not reset. A socket closed with bytes it never read is reset, and a reset
            // peer may discard what it had received but not yet read (Windows does): our last
            // frames. Stopping the writer ends our side; the reader takes what still comes until
            // the peer, having read to that end, closes too.
            writer.stop().await;
            let left = deadline.saturating_duration_since(citadel_io::time::Instant::now());
            if citadel_io::time::timeout(left, &mut reader).await.is_err() {
                log::warn!(target: "citadel", "The peer did not close within the drain's deadline");
            }
            Ended::Deliberate(res.map(|_| ()).map_err(|err| NetworkError::generic(err.to_string())))
        }
        () = repath => Ended::Stream(Err(NetworkError::msg("the path was found dead"))),
        Some(stream) = displaced => Ended::Displaced(stream),
        res = &mut reader => Ended::Stream(res),
    };
    writer.stop().await;
    ended
}
