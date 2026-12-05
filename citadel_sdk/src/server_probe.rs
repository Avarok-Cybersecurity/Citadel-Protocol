//! [`ProtocolRemoteExt::probe_server`](crate::prelude::ProtocolRemoteExt::probe_server) and
//! [`ProtocolRemoteExt::repath_session`](crate::prelude::ProtocolRemoteExt::repath_session) and
//! [`ProtocolRemoteExt::abandon_session`](crate::prelude::ProtocolRemoteExt::abandon_session), the
//! C2S calls a connection supervisor makes.

use crate::prelude::*;
use futures::StreamExt;
use std::time::Duration;

pub(crate) async fn probe_server<R: Ratchet, Rem: Remote<R>>(
    remote: &Rem,
    cid: u64,
    timeout: Duration,
) -> ServerProbeOutcome {
    let request = NodeRequest::ProbeServer(ProbeServer {
        session_cid: cid,
        timeout,
    });
    let mut results = match remote.send_callback_subscription(request).await {
        Ok(results) => results,
        Err(err) => return ServerProbeOutcome::Error(err),
    };
    while let Some(result) = results.next().await {
        if let NodeResult::ServerProbe(result) = result {
            return result.outcome;
        }
    }
    ServerProbeOutcome::Error(citadel_io::error!(
        citadel_io::ErrorCode::RemoteKernelStreamDied,
        "probe_server"
    ))
}

pub(crate) async fn repath_session<R: Ratchet, Rem: Remote<R>>(
    remote: &Rem,
    cid: u64,
) -> Result<bool, NetworkError> {
    let request = NodeRequest::RepathSession(RepathSession { session_cid: cid });
    let mut results = remote.send_callback_subscription(request).await?;
    repath_answered(&mut results).await
}

/// Whether the session is healing, as the repath's subscription answers it. The node answers a
/// repath itself, at once, so the wait is the server-answer bound.
async fn repath_answered<R, S>(results: &mut S) -> Result<bool, NetworkError>
where
    R: Ratchet,
    S: futures::Stream<Item = NodeResult<R>> + Unpin,
{
    crate::answer_wait::await_answer(
        results,
        crate::answer_wait::SERVER_ANSWER_TIMEOUT,
        "repath_session",
        || {
            citadel_io::error!(
                citadel_io::ErrorCode::RemoteKernelStreamDied,
                "repath_session"
            )
        },
        |result| match result {
            NodeResult::Repath(result) => Some(Ok(result.healing)),
            _ => None,
        },
    )
    .await
}

pub(crate) async fn abandon_session<R: Ratchet, Rem: Remote<R>>(
    remote: &Rem,
    cid: u64,
) -> Result<(), NetworkError> {
    let request = NodeRequest::AbandonSession(AbandonSession { session_cid: cid });
    let mut results = remote.send_callback_subscription(request).await?;
    while let Some(result) = results.next().await {
        if let NodeResult::Disconnect(_) = result.into_result()? {
            return Ok(());
        }
    }
    Err(citadel_io::error!(
        citadel_io::ErrorCode::RemoteKernelStreamDied,
        "abandon_session"
    ))
}

#[cfg(test)]
#[path = "server_probe_tests.rs"]
mod tests;
