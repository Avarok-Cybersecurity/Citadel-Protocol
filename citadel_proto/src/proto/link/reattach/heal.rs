//! The client's supervised link: when a managed session's stream ends, redial the server and
//! reattach the session over the new path, on the link policy's heal schedule, until the
//! reattach grace runs out.
//!
//! [`next_attempt`] is the schedule, pure; [`client_heal`] runs it against the network. A refusal
//! ends the heal at once: the server no longer holds the session, so the session ends as a dropped
//! one always did and its application signs in again. Every step is reported to the kernel
//! ([`super::heal_event`]).

use super::frame::{decode_answer, encode_reattach, read_frame, write_frame, MAX_FIRST_FRAME_LEN};
use super::heal_event::{wait_until, HealFailure, HealStep, LinkHealEvent};
use super::{seal_proof, Reattach, ReattachAnswer, ReattachBinding, ReattachRefusal};
use crate::proto::endpoint_crypto_accessor::EndpointCryptoAccessor;
use crate::proto::link::journal::resume::{client_journal, client_resumes};
use crate::proto::link::{C2sEstablisher, C2sPath, ManagedLinks, Millis};
use crate::proto::misc::platform_ops::PlatformOps;
use crate::proto::node_result::NodeResult;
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
    Refused(ReattachRefusal),
}

/// Why one attempt did not come to anything, as reported and as logged.
struct Failure {
    reason: HealFailure,
    err: NetworkError,
}

fn failed(reason: HealFailure) -> impl FnOnce(NetworkError) -> Failure {
    move |err| Failure { reason, err }
}

/// Tells the session's kernel of one step of the heal. A kernel that is gone has nobody to tell.
fn report<R: Ratchet, T: PlatformOps>(
    session: &CitadelSession<R, T>,
    cid: u64,
    attempt: u32,
    step: HealStep,
) {
    let event = NodeResult::LinkHeal(LinkHealEvent {
        session_cid: cid,
        attempt,
        step,
    });
    if session.kernel_tx.unbounded_send(event).is_err() {
        log::trace!(target: "citadel", "Kernel gone before C2S session {cid}'s heal step could be delivered");
    }
}

/// Heals `session`'s dropped path; `Some` is the new stream the session carries on over. Each
/// failed attempt, and how the heal ended, is reported to the kernel (`NodeResult::LinkHeal`); a
/// heal stopped on purpose reports nothing more.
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
    let mut due = next_attempt(links.policy(), dropped, dropped, 1);
    let mut attempt = 0u32;
    while let Some(at) = due {
        attempt += 1;
        citadel_io::tokio::select! {
            () = clock.sleep_until(at) => {}
            _ = stopper.recv() => return None,
        }
        let deadline = clock.now().after(links.policy().seal_deadline);
        let outcome = citadel_io::tokio::select! {
            outcome = reattach_once(session, &dial, cid, &token) => outcome,
            () = clock.sleep_until(deadline) => Err(Failure {
                reason: HealFailure::TimedOut,
                err: NetworkError::msg("the reattach took longer than the seal deadline"),
            }),
            _ = stopper.recv() => return None,
        };
        match outcome {
            Ok(Attempt::Reattached(stream)) => {
                log::info!(target: "citadel", "C2S session {cid} reattached on attempt {attempt}");
                report(session, cid, attempt, HealStep::Reattached);
                return Some(stream);
            }
            Ok(Attempt::Refused(reason)) => {
                report(session, cid, attempt, HealStep::Refused { reason });
                return None;
            }
            Err(Failure { reason, err }) => {
                log::warn!(target: "citadel", "C2S session {cid}: reattach attempt {attempt} failed ({reason:?}): {err}");
                let now = clock.now();
                due = next_attempt(links.policy(), dropped, now, attempt + 1);
                let next_retry_in = due.map(|at| wait_until(now, at));
                let detail = err.into_string();
                let step = HealStep::Failed {
                    reason,
                    detail,
                    next_retry_in,
                };
                report(session, cid, attempt, step);
            }
        }
    }
    report(session, cid, attempt, HealStep::GaveUp);
    None
}

async fn reattach_once<R: Ratchet, T: PlatformOps>(
    session: &CitadelSession<R, T>,
    dial: &HealDial,
    cid: u64,
    token: &ResumeToken,
) -> Result<Attempt<T::Stream>, Failure> {
    let journal = match client_journal(session) {
        Ok(journal) => journal,
        Err(reason) => return Ok(Attempt::Refused(reason)),
    };
    let attempt = session.link.next_attempt();
    let frame = EndpointCryptoAccessor::C2S(session.state_container.clone())
        .borrow_hr(None, |ratchet, _| {
            let binding = ReattachBinding {
                cid,
                attempt,
                ratchet_version: ratchet.version(),
                received: journal.received,
                resend_floor: journal.resend_floor,
                sent: journal.sent,
                rekey_abandoned: journal.rekey_abandoned,
            };
            seal_proof(ratchet, &binding, token).map(|proof| Reattach { binding, proof })
        })
        .map_err(failed(HealFailure::Local))?
        .map_err(failed(HealFailure::Local))?;
    let C2sPath { mut stream, .. } = C2sEstablisher::<T>::open_path(
        &session.client_config,
        dial.verification,
        session.remote_peer,
        dial.endpoint.clone(),
        &session.session_manager.local_rebinder(),
    )
    .await
    .map_err(failed(HealFailure::Unreachable))?;
    let broke = |err: std::io::Error| {
        failed(HealFailure::Interrupted)(NetworkError::generic(err.to_string()))
    };
    let encoded = encode_reattach(&frame).map_err(failed(HealFailure::Local))?;
    write_frame(&mut stream, &encoded).await.map_err(broke)?;
    let answer = read_frame(&mut stream, MAX_FIRST_FRAME_LEN)
        .await
        .map_err(broke)?;
    match decode_answer(&answer).map_err(failed(HealFailure::Interrupted))? {
        ReattachAnswer::Reattached(reattached) => {
            if reattached.latest_version != frame.binding.ratchet_version {
                log::info!(target: "citadel", "C2S session {cid} reattached at ratchet version {} (sealed under {})", reattached.latest_version, frame.binding.ratchet_version);
            }
            Ok(match client_resumes(session, reattached.received) {
                Ok(()) => Attempt::Reattached(stream),
                Err(reason) => Attempt::Refused(reason),
            })
        }
        ReattachAnswer::Refused(refused) => {
            log::warn!(target: "citadel", "C2S session {cid}: the server refused the reattach: {:?}", refused.reason);
            Ok(Attempt::Refused(refused.reason))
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
