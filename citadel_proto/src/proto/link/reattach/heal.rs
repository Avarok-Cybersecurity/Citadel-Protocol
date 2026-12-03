//! The client's supervised link: when a managed session's stream ends, redial the server and
//! reattach the session over the new path, on the link policy's heal schedule, until the
//! reattach grace runs out.
//!
//! [`next_attempt`] is the schedule, pure; [`client_heal`] runs it against the network. A refusal
//! ends the heal at once: the server no longer holds the session, so the session ends as a dropped
//! one always did and its application signs in again.

use super::frame::{decode_answer, encode_reattach, read_frame, write_frame, MAX_FIRST_FRAME_LEN};
use super::{seal_proof, Reattach, ReattachAnswer, ReattachBinding};
use crate::proto::endpoint_crypto_accessor::EndpointCryptoAccessor;
use crate::proto::link::{C2sEstablisher, C2sPath, ManagedLinks, Millis};
use crate::proto::misc::platform_ops::PlatformOps;
use crate::proto::session::CitadelSession;
use crate::proto::session_resume::ResumeToken;
use citadel_crypt::ratchets::Ratchet;
use citadel_io::tokio::sync::broadcast;
use citadel_io::{CertVerification, NetworkError, WebSocketEndpoint};
use citadel_link::{LinkPolicy, Role};

/// How a client dialled its server, to dial it again the same way.
#[derive(Clone, Debug)]
pub(crate) struct HealDial {
    pub(crate) verification: CertVerification,
    pub(crate) endpoint: Option<WebSocketEndpoint>,
}

/// When heal attempt `attempt` (1-based) may start, the previous one having ended at `now`, for a
/// link that dropped at `dropped`; `None` once the policy gives up: past its attempt cap, or at a
/// start no earlier than the reattach grace (or `give_up_after`, if sooner) after the drop.
pub(crate) fn next_attempt(
    policy: &LinkPolicy,
    dropped: Millis,
    now: Millis,
    attempt: u32,
) -> Option<Millis> {
    if policy.heal.max_attempts.is_some_and(|max| attempt > max) {
        return None;
    }
    let limit = policy
        .heal
        .give_up_after
        .map_or(policy.reattach_grace, |after| {
            after.min(policy.reattach_grace)
        });
    let at = now.after(policy.heal_wait(attempt, Role::Leader));
    (at < dropped.after(limit)).then_some(at)
}

/// What one attempt came to.
enum Attempt<S> {
    Reattached(S),
    Refused,
}

/// Heals `session`'s dropped path; `Some` is the new stream the session carries on over.
pub(crate) async fn client_heal<R: Ratchet, T: PlatformOps>(
    session: &CitadelSession<R, T>,
    links: &ManagedLinks,
    cid: u64,
    token: ResumeToken,
    stopper: &mut broadcast::Receiver<()>,
) -> Option<T::Stream> {
    let dial = session.link.dial()?.clone();
    let clock = links.clock().clone();
    let dropped = clock.now();
    let mut now = dropped;
    for attempt in 1u32.. {
        let at = next_attempt(links.policy(), dropped, now, attempt)?;
        citadel_io::tokio::select! {
            () = clock.sleep_until(at) => {}
            _ = stopper.recv() => return None,
        }
        let deadline = clock.now().after(links.policy().seal_deadline);
        let outcome = citadel_io::tokio::select! {
            outcome = reattach_once(session, &dial, cid, &token) => outcome,
            () = clock.sleep_until(deadline) => Err(NetworkError::msg("the reattach took longer than the seal deadline")),
            _ = stopper.recv() => return None,
        };
        match outcome {
            Ok(Attempt::Reattached(stream)) => {
                log::info!(target: "citadel", "C2S session {cid} reattached on attempt {attempt}");
                return Some(stream);
            }
            Ok(Attempt::Refused) => return None,
            Err(err) => {
                log::warn!(target: "citadel", "C2S session {cid}: reattach attempt {attempt} failed: {err}")
            }
        }
        now = clock.now();
    }
    None
}

async fn reattach_once<R: Ratchet, T: PlatformOps>(
    session: &CitadelSession<R, T>,
    dial: &HealDial,
    cid: u64,
    token: &ResumeToken,
) -> Result<Attempt<T::Stream>, NetworkError> {
    let attempt = session.link.next_attempt();
    let frame = EndpointCryptoAccessor::C2S(session.state_container.clone()).borrow_hr(
        None,
        |ratchet, _| {
            let binding = ReattachBinding {
                cid,
                attempt,
                ratchet_version: ratchet.version(),
            };
            seal_proof(ratchet, &binding, token).map(|proof| Reattach { binding, proof })
        },
    )??;
    let C2sPath { mut stream, .. } = C2sEstablisher::<T>::open_path(
        &session.client_config,
        dial.verification,
        session.remote_peer,
        dial.endpoint.clone(),
        &session.session_manager.local_rebinder(),
    )
    .await?;
    let io = |err: std::io::Error| NetworkError::generic(err.to_string());
    write_frame(&mut stream, &encode_reattach(&frame)?)
        .await
        .map_err(io)?;
    let answer = read_frame(&mut stream, MAX_FIRST_FRAME_LEN)
        .await
        .map_err(io)?;
    match decode_answer(&answer)? {
        ReattachAnswer::Reattached(reattached) => {
            if reattached.latest_version != frame.binding.ratchet_version {
                log::info!(target: "citadel", "C2S session {cid} reattached at ratchet version {} (sealed under {})", reattached.latest_version, frame.binding.ratchet_version);
            }
            Ok(Attempt::Reattached(stream))
        }
        ReattachAnswer::Refused(refused) => {
            log::warn!(target: "citadel", "C2S session {cid}: the server refused the reattach: {:?}", refused.reason);
            Ok(Attempt::Refused)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::link::test_policy::policy;
    use std::time::Duration;

    const DROP: Millis = Millis(10_000);

    #[test]
    fn the_first_attempt_is_at_once_and_later_ones_back_off() {
        let p = policy();
        assert_eq!(next_attempt(&p, DROP, DROP, 1), Some(DROP));
        assert_eq!(
            next_attempt(&p, DROP, DROP, 2),
            Some(DROP.after(Duration::from_secs(1)))
        );
        assert_eq!(
            next_attempt(&p, DROP, DROP, 3),
            Some(DROP.after(Duration::from_secs(2)))
        );
    }

    #[test]
    fn the_heal_gives_up_past_its_attempt_cap() {
        let p = policy();
        let cap = p.heal.max_attempts.unwrap();
        assert!(next_attempt(&p, DROP, DROP, cap).is_some());
        assert_eq!(next_attempt(&p, DROP, DROP, cap + 1), None);
    }

    #[test]
    fn no_attempt_starts_once_the_grace_has_run_out() {
        let mut p = policy();
        p.heal.max_attempts = None;
        let grace_end = DROP.after(p.reattach_grace);
        let just_before = Millis(grace_end.0 - 1);
        assert_eq!(next_attempt(&p, DROP, just_before, 1), Some(just_before));
        assert_eq!(next_attempt(&p, DROP, grace_end, 1), None);
        p.heal.give_up_after = Some(Duration::from_secs(5));
        assert_eq!(
            next_attempt(&p, DROP, DROP.after(Duration::from_secs(5)), 1),
            None
        );
    }
}
