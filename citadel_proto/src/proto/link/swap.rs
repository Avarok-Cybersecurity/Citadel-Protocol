//! The C2S stream swap: a session outlives the stream it runs on.
//!
//! [`run_links`] runs a session over one stream at a time. When the stream ends without the session
//! being ended on purpose, a managed node holds the session instead of ending it: a server waits
//! up to its `reattach_grace` for its client to reattach ([`super::reattach::serve`]), a client
//! heals the path itself ([`super::reattach::heal`]). Either way the session, its ratchet and the
//! packets queued behind the old stream carry on over the next stream. Only when no stream comes
//! does the session end, as it always did when its stream ended.

use super::reattach::heal::{client_heal, HealDial};
use super::reattach::replay::replay_unacknowledged;
use crate::constants::{protocol_version_at_least, LINK_REATTACH_SINCE};
use crate::proto::link::ManagedLinks;
use crate::proto::misc;
use crate::proto::misc::dual_rwlock::DualRwLock;
use crate::proto::misc::platform_ops::PlatformOps;
use crate::proto::outbound_sender::OutboundPrimaryStreamReceiver;
use crate::proto::packet::HeaderObfuscator;
use crate::proto::session::{CitadelSession, SessionEnd, SessionState};
use crate::proto::session_resume::ResumeToken;
use crate::proto::traffic::meter::StreamMeter;
use bytes::BytesMut;
use citadel_crypt::ratchets::Ratchet;
use citadel_io::tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};
use citadel_io::tokio::sync::{broadcast, Notify};
use citadel_io::NetworkError;
use citadel_wire::exports::Connection;
use futures::StreamExt;
use std::sync::atomic::{AtomicU64, Ordering};

/// A session's side of the swap: where a server's reattach hands it a new stream, how a client
/// dials one, and the attempt counter every reattach proof binds.
pub(crate) struct SessionLink<T: PlatformOps> {
    swaps: UnboundedSender<T::Stream>,
    incoming: DualRwLock<Option<UnboundedReceiver<T::Stream>>>,
    attempts: AtomicU64,
    /// Client side: how the server was dialled, to dial it again the same way.
    dial: Option<HealDial>,
    /// Ends the stream the session runs on as though it dropped ([`SessionLink::repath`]).
    repath: Notify,
}

impl<T: PlatformOps> SessionLink<T> {
    pub(crate) fn new(dial: Option<HealDial>) -> Self {
        let (swaps, incoming) = unbounded_channel();
        Self {
            swaps,
            incoming: DualRwLock::from(Some(incoming)),
            attempts: AtomicU64::new(0),
            dial,
            repath: Notify::new(),
        }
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

    fn take_incoming(&self) -> Option<UnboundedReceiver<T::Stream>> {
        inner_mut!(self.incoming).take()
    }
}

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
/// session was issued a resume token, and on a client only against a server that answers a
/// reattach. A session ending on purpose is never held.
pub(crate) fn hold_for<R: Ratchet, T: PlatformOps>(session: &CitadelSession<R, T>) -> Option<Hold> {
    let links = session.session_manager.link_mode().managed()?.clone();
    if session.state.get() != SessionState::Connected {
        return None;
    }
    let cid = session.session_cid.get()?;
    if session.is_server {
        let token = session.resume.get().issued()?;
        return Some(Hold::Server { links, cid, token });
    }
    session.link.dial()?;
    let server_version = inner_state!(session.state_container).adjacent_protocol_version;
    if !protocol_version_at_least(server_version, LINK_REATTACH_SINCE) {
        return None;
    }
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
}

/// Runs `session` over `stream`, then over each stream that replaces it, until one ends with no
/// successor. `preface` is a first frame already read from `stream`, to be read again first.
pub(crate) async fn run_links<R: Ratchet, T: PlatformOps>(
    session: CitadelSession<R, T>,
    stream: T::Stream,
    preface: Option<BytesMut>,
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
                let _ = replay_unacknowledged(&session);
                next = (stream, None);
                continue;
            }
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
            Some(stream) => {
                let _ = replay_unacknowledged(&session);
                next = (stream, None);
            }
            None => return res.map(|_| SessionEnd::Stream),
        }
    }
}

async fn run_one<R: Ratchet, T: PlatformOps>(
    session: &CitadelSession<R, T>,
    mut stream: T::Stream,
    preface: Option<BytesMut>,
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
    let (writer, reader) = misc::safe_split_stream(stream);
    let reader = futures::stream::iter(preface.map(Ok)).chain(reader);
    let obfuscator = HeaderObfuscator::new(session.is_server, session.header_obfuscator_settings);
    let writer =
        CitadelSession::<R, T>::write_outbound(outbound, writer, obfuscator.clone(), meter.clone());
    let reader = CitadelSession::execute_inbound_stream(
        reader,
        session.clone(),
        None,
        obfuscator,
        meter.clone(),
    );
    let repath = session.link.repath.notified();
    let displaced = async {
        match incoming.as_mut() {
            Some(incoming) => incoming.recv().await,
            None => std::future::pending().await,
        }
    };
    // Which half ended the run, not merely that one did: a refused registration and a hang-up
    // both end `Ok(())`, and only one may reach the caller as an error. Biased, writer first and
    // reader last: a final reply the reader queued in one pass is on the socket before the next
    // pass can see the stopper. A writer that ends cleanly had its queue closed by the session,
    // which has nothing left to hold.
    citadel_io::tokio::select! {
        biased;
        res = writer => match res {
            Ok(()) => Ended::Finished,
            Err(err) => Ended::Stream(Err(err)),
        },
        res = stopper.recv() => Ended::Deliberate(res.map(|_| ()).map_err(|err| NetworkError::generic(err.to_string()))),
        () = repath => Ended::Stream(Err(NetworkError::msg("the path was found dead"))),
        Some(stream) = displaced => Ended::Displaced(stream),
        res = reader => Ended::Stream(res),
    }
}
