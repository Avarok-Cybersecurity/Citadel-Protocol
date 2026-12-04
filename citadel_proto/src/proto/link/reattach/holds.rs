//! The server's reattach bookkeeping, and the admission rule a reattach must pass. Pure: the
//! caller supplies the time, the session's resume token and the proof check, so every refusal is
//! reachable from a test.

use super::{Reattach, ReattachRefusal};
use crate::proto::link::{ManagedLinks, Millis};
use crate::proto::session_resume::ResumeToken;
use std::collections::HashMap;
use std::time::Duration;

struct Held {
    /// The token of the session this entry describes: another token is another session.
    token: ResumeToken,
    /// When the path dropped; `None` while a path is attached.
    dropped_at: Option<Millis>,
    /// The highest attempt admitted for this session. Kept across drops, so a frame admitted
    /// once can never be admitted again.
    last_attempt: Option<u64>,
}

/// Each session's reattach state, by CID (§5.2, Q2). An entry exists from the session's first
/// drop or reattach until it ends.
pub(crate) struct ReattachHolds {
    grace: Duration,
    held: HashMap<u64, Held>,
}

impl ReattachHolds {
    /// The grace is the node's `ManagedLinks::reattach_grace`: one setting, required, no default.
    pub(crate) fn new(links: &ManagedLinks) -> Self {
        Self {
            grace: links.reattach_grace(),
            held: HashMap::new(),
        }
    }

    fn entry(&mut self, cid: u64, token: ResumeToken) -> &mut Held {
        let held = self.held.entry(cid).or_insert(Held {
            token,
            dropped_at: None,
            last_attempt: None,
        });
        if !held.token.same_as(&token) {
            *held = Held {
                token,
                dropped_at: None,
                last_attempt: None,
            };
        }
        held
    }

    /// The path of `cid`'s session, issued `token`, dropped at `now`: hold it for the grace.
    pub(crate) fn dropped(&mut self, cid: u64, token: ResumeToken, now: Millis) {
        self.entry(cid, token).dropped_at = Some(now);
    }

    /// `cid`'s session, issued `token`, ended for good. A newer session of the CID keeps its own.
    pub(crate) fn release(&mut self, cid: u64, token: &ResumeToken) {
        if self
            .held
            .get(&cid)
            .is_some_and(|held| held.token.same_as(token))
        {
            let _ = self.held.remove(&cid);
        }
    }

    /// Admits `frame` at `now` for the session the server holds for its CID, issued `token`
    /// (`None`: no session, or one never admitted). `proof_opens` opens the proof under that
    /// session's ratchet and token; it is asked only once the claim is inside the grace with a
    /// fresh attempt. A session whose path is still attached is admitted too: its client proves it
    /// holds the keys, so the old path is a half-open one the server had not yet seen end.
    pub(crate) fn admit(
        &mut self,
        frame: &Reattach,
        token: Option<ResumeToken>,
        now: Millis,
        proof_opens: impl FnOnce(&ResumeToken) -> bool,
    ) -> Result<(), ReattachRefusal> {
        let binding = frame.binding;
        let token = token.ok_or(ReattachRefusal::NotHeld)?;
        let grace = self.grace;
        let held = self.entry(binding.cid, token);
        if held.dropped_at.is_some_and(|at| now >= at.after(grace)) {
            let _ = self.held.remove(&binding.cid);
            return Err(ReattachRefusal::GraceExpired);
        }
        if held
            .last_attempt
            .is_some_and(|last| binding.attempt <= last)
        {
            return Err(ReattachRefusal::StaleAttempt);
        }
        if !proof_opens(&held.token) {
            return Err(ReattachRefusal::ProofInvalid);
        }
        held.last_attempt = Some(binding.attempt);
        held.dropped_at = None;
        Ok(())
    }
}
