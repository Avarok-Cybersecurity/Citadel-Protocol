//! Ending a C2S session locally, without the server's ack (`NodeRemote::abandon_session`).
//!
//! A link that died silently (a network change, sleep) leaves the client's session looking
//! connected until its keep-alive gives up, and every login for the account meanwhile is refused
//! here with "Session for CID .. already exists". A connection supervisor that has seen its
//! probes time out abandons the session instead: it is stopped and forgotten at once, its
//! transport dropped, and the CID freed. The server is not waited on: the session it still holds
//! is replaced by the next login's resume token (see `session_resume`).
//!
//! A client's session is first bid farewell: a disconnect STAGE0 queued ahead of the stop, which
//! the session's writer puts on the socket before it sees the stop (`link::swap::run_one` polls
//! the writer first). On a live link it ends the session at the server, which tells the
//! session's peers; a managed server would otherwise hold it for a reattach that never comes
//! (`link::reattach`), and they would not hear until its grace ran out. On a dead link it reaches
//! nobody, and costs nothing.

use crate::error::NetworkError;
use crate::prelude::Ticket;
use crate::proto::endpoint_crypto_accessor::EndpointCryptoAccessor;
use crate::proto::misc::platform_ops::PlatformOps;
use crate::proto::packet_crafter::do_disconnect::craft_stage0;
use crate::proto::session::CitadelSession;
use crate::proto::session_manager::{CitadelSessionManager, SESSION_DROP_GRACE};
use citadel_crypt::ratchets::Ratchet;
use citadel_io::{error, ErrorCode};
use std::future::Future;

impl<R: Ratchet, T: PlatformOps> CitadelSessionManager<R, T> {
    /// Stops and forgets every session this node holds for `cid`, admitted or still connecting.
    /// The returned future resolves once the admitted one has dropped (its teardown done), or
    /// after [`SESSION_DROP_GRACE`] if it has not; a login started after that cannot meet it.
    pub fn abandon_session(
        &self,
        cid: u64,
    ) -> Result<impl Future<Output = ()> + Send + 'static, NetworkError> {
        // Its state is never locked under the manager's lock: the farewell is crafted between.
        let live: Vec<_> = inner!(self)
            .sessions
            .of_cid(cid)
            .map(|(_, (_, s))| s.clone())
            .collect();
        for live in &live {
            bid_farewell(live);
        }
        let (session, had_provisional) = {
            let mut this = inner_mut!(self);
            let had_provisional = this
                .provisional_connections
                .values()
                .any(|(_, _, sess)| sess.session_cid.get() == Some(cid));
            (
                this.stop_and_forget(crate::proto::session_map::AdmissionTarget::Account(cid)),
                had_provisional,
            )
        };
        let dropped = match session {
            None if !had_provisional => {
                return Err(error!(ErrorCode::SessionManagerNotActiveSession, cid))
            }
            None => None,
            Some(session) => {
                session.shutdown();
                let (tx, rx) = citadel_io::tokio::sync::oneshot::channel::<()>();
                // A login already waiting on this session's drop holds the listener; it is told.
                let listening = session.drop_listener.atomic_set_if_none(tx).is_none();
                listening.then_some(rx)
            }
        };
        Ok(async move {
            if let Some(dropped) = dropped {
                if citadel_io::time::timeout(SESSION_DROP_GRACE, dropped)
                    .await
                    .is_err()
                {
                    log::warn!(target: "citadel", "Abandoned session {cid} did not drop within {SESSION_DROP_GRACE:?}");
                }
            }
        })
    }
}

/// Queues a client session's farewell (see the module docs). A server's session, or one not
/// connected, is bid none; one whose keys or stream are gone cannot be.
fn bid_farewell<R: Ratchet, T: PlatformOps>(session: &CitadelSession<R, T>) {
    if session.is_server || !session.state.is_connected() {
        return;
    }
    let timestamp = session.time_tracker.get_global_time_ns();
    let packet = EndpointCryptoAccessor::C2S(session.state_container.clone())
        .borrow_hr(None, |ratchet, state| {
            let settings = state.session_security_settings.as_ref()?;
            Some(craft_stage0(
                ratchet,
                Ticket(0),
                timestamp,
                settings.security_level,
            ))
        })
        .ok()
        .flatten();
    let sent = packet.map(|packet| session.send_to_primary_stream(None, packet));
    if !matches!(sent, Some(Ok(()))) {
        log::trace!(target: "citadel", "Abandoned session {:?} could not be bid farewell", session.session_cid.get());
    }
}
