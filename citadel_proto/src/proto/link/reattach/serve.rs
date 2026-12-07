//! The server's side of a reattach: holding a session whose stream dropped, and answering a
//! client that comes back for it over a fresh path.

use super::frame::{
    encode_answer, encode_outdated_answer, read_first_frame, write_frame, FirstFrame,
};
use super::{proof_opens, Reattach, ReattachAnswer, ReattachRefusal, ReattachRefused, Reattached};
use crate::proto::endpoint_crypto_accessor::EndpointCryptoAccessor;
use crate::proto::link::journal::resume::{ends_the_session, server_resumes};
use crate::proto::link::{login_deadline, ManagedLinks};
use crate::proto::misc::platform_ops::PlatformOps;
use crate::proto::packet_crafter::peer_cmd::C2S_IDENTITY_CID;
use crate::proto::session::CitadelSession;
use crate::proto::session_manager::CitadelSessionManager;
use crate::proto::session_resume::ResumeToken;
use citadel_crypt::ratchets::Ratchet;
use citadel_io::tokio::sync::broadcast;
use citadel_io::tokio::sync::mpsc::UnboundedReceiver;
use citadel_io::NetworkError;

/// Holds `session`, whose stream dropped, until its client reattaches (`Some`: the new stream),
/// the grace runs out, or the session is ended (`None`). While held it is not probed for liveness:
/// the grace is its deadline.
pub(crate) async fn server_hold<R: Ratchet, T: PlatformOps>(
    session: &CitadelSession<R, T>,
    links: &ManagedLinks,
    cid: u64,
    token: ResumeToken,
    incoming: &mut Option<UnboundedReceiver<T::Stream>>,
    stopper: &mut broadcast::Receiver<()>,
) -> Option<T::Stream> {
    let incoming = incoming.as_mut()?;
    let clock = links.clock().clone();
    let now = clock.now();
    session.session_manager.reattach_dropped(cid, token, now);
    inner_mut_state!(session.state_container).link_held = true;
    log::info!(target: "citadel", "C2S session {cid} lost its stream; held for {:?} for its client to reattach", links.reattach_grace());
    let next = citadel_io::tokio::select! {
        stream = incoming.recv() => stream,
        () = clock.sleep_until(now.after(links.reattach_grace())) => None,
        _ = stopper.recv() => None,
    };
    let mut state = inner_mut_state!(session.state_container);
    state.link_held = false;
    if next.is_some() {
        let heard = session.time_tracker.get_global_time_ns();
        let _ = state.network_stats.last_keep_alive.replace(heard);
    }
    next
}

/// Answers a client's `frame` on `stream`, and on success hands the stream to the session it
/// reattached.
pub(crate) async fn serve<R: Ratchet, T: PlatformOps>(
    session_manager: &CitadelSessionManager<R, T>,
    mut stream: T::Stream,
    frame: Reattach,
) -> Result<(), NetworkError> {
    let (answer, session) = session_manager.admit_reattach(&frame);
    write_frame(&mut stream, &encode_answer(&answer)?)
        .await
        .map_err(|err| NetworkError::generic(err.to_string()))?;
    match (answer, session) {
        (ReattachAnswer::Reattached(_), Some(session)) => {
            if !session.link.offer(stream) {
                log::warn!(target: "citadel", "C2S session {} ended before its reattached stream reached it", frame.binding.cid);
            }
        }
        (answer, _) => {
            log::info!(target: "citadel", "Reattach for {} answered {answer:?}", frame.binding.cid)
        }
    }
    Ok(())
}

impl<R: Ratchet, T: PlatformOps> CitadelSessionManager<R, T> {
    /// Runs a new inbound path: a reattach is answered and handed to its session, and `session`
    /// (the provisional one made for the path) is discarded; anything else runs `session`, which
    /// reads the first frame again as its own.
    pub(crate) async fn run_inbound(
        self,
        session: CitadelSession<R, T>,
        peer_addr: std::net::SocketAddr,
        mut stream: T::Stream,
    ) -> Result<(), NetworkError> {
        // The path's first frame is bounded by the login deadline the session would have had, on
        // the same clock: a reattach is a login by other means.
        let deadline = login_deadline(&self.link_mode());
        let first = citadel_io::tokio::select! {
            read = read_first_frame(&mut stream) => read,
            () = deadline.reached() => Err(NetworkError::msg("no first frame arrived within the login deadline")),
        };
        let frame = match first {
            Ok(FirstFrame::Other(preface)) => {
                return Self::execute_session_with_safe_shutdown(
                    self,
                    session,
                    peer_addr,
                    stream,
                    Some(preface),
                )
                .await
            }
            Ok(FirstFrame::Reattach(frame)) => Ok(Some(frame)),
            Ok(FirstFrame::Outdated) => Ok(None),
            Err(err) => Err(err),
        };
        session.shutdown();
        self.clear_provisional_session(&session.provisional_key, session.init_time);
        match frame? {
            Some(frame) => serve(&self, stream, frame).await,
            None => write_frame(&mut stream, &encode_outdated_answer()?)
                .await
                .map_err(|err| NetworkError::generic(err.to_string())),
        }
    }

    /// The answer to `frame`, and the session it reattaches when it is admitted.
    pub(crate) fn admit_reattach(
        &self,
        frame: &Reattach,
    ) -> (ReattachAnswer, Option<CitadelSession<R, T>>) {
        let refused = |reason| ReattachAnswer::Refused(ReattachRefused { reason });
        let Some(links) = self.link_mode().managed().cloned() else {
            return (refused(ReattachRefusal::NotHeld), None);
        };
        let binding = frame.binding;
        // Each signed-in device of the account holds its own session; the proof opens under
        // the one this client's link belongs to.
        let sessions: Vec<_> = inner!(self)
            .sessions
            .of_cid(binding.cid)
            .map(|(_, (_, session))| session.clone())
            .collect();
        if sessions.is_empty() {
            return (refused(ReattachRefusal::NotHeld), None);
        }
        let now = links.clock().now();
        let mut tried = sessions.into_iter().map(|session| {
            let token = session.resume.get().issued();
            // Opened before the manager's lock is taken: the session's state is never locked
            // under it.
            let opened = token.and_then(|token| {
                EndpointCryptoAccessor::C2S(session.state_container.clone())
                    .borrow_hr(Some(binding.ratchet_version), |ratchet, state| {
                        let latest = state
                            .get_virtual_connection_crypto(C2S_IDENTITY_CID)
                            .and_then(|crypto| crypto.get_ratchet(None))
                            .map(|latest| latest.version());
                        (proof_opens(ratchet, &binding, &token, &frame.proof), latest)
                    })
                    .ok()
            });
            (session, token, opened)
        });
        let first = tried.next().expect("at least one session");
        let (session, token, opened) = if first.2.is_some_and(|(opens, _)| opens) {
            first
        } else {
            tried
                .find(|(_, _, opened)| opened.is_some_and(|(opens, _)| opens))
                .unwrap_or(first)
        };
        let (opens, latest_version) = opened.unwrap_or((false, None));
        let admitted = inner_mut!(self)
            .reattach_holds
            .as_mut()
            .map(|holds| holds.admit(frame, token, now, |_| opens))
            .unwrap_or(Err(ReattachRefusal::NotHeld));
        let resumed = admitted.and_then(|()| {
            server_resumes(&session, &binding).inspect_err(|reason| {
                if ends_the_session(*reason) {
                    log::warn!(target: "citadel", "C2S session {} cannot resume whole ({reason:?}); it ends, and its client signs in afresh", binding.cid);
                    session.shutdown();
                }
            })
        });
        match (resumed, latest_version) {
            (Ok(received), Some(latest_version)) => (
                ReattachAnswer::Reattached(Reattached {
                    latest_version,
                    received,
                }),
                Some(session),
            ),
            (Ok(_), None) => (refused(ReattachRefusal::ProofInvalid), None),
            (Err(reason), _) => (refused(reason), None),
        }
    }

    /// Server side: `cid`'s session, issued `token`, lost its stream at `now`.
    pub(crate) fn reattach_dropped(
        &self,
        cid: u64,
        token: ResumeToken,
        now: crate::proto::link::Millis,
    ) {
        if let Some(holds) = inner_mut!(self).reattach_holds.as_mut() {
            holds.dropped(cid, token, now);
        }
    }

    /// Server side: `cid`'s session, issued `token`, ended for good.
    pub(crate) fn reattach_released(&self, cid: u64, token: &ResumeToken) {
        if let Some(holds) = inner_mut!(self).reattach_holds.as_mut() {
            holds.release(cid, token);
        }
    }
}
