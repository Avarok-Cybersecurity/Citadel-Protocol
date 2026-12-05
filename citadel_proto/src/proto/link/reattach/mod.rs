//! Reattach: a new path, the same seal (`ROBUST-CONNECTION-MANAGER.md` §5.2).
//!
//! When a managed C2S link drops, both ends keep the sealed session: the server for its
//! `reattach_grace`, the client while it heals. The client dials a fresh path and sends a
//! [`Reattach`] as that path's first frame ([`frame`]); the server checks it against the session it
//! holds ([`ReattachHolds`]) and answers [`ReattachAnswer`]. On `Reattached` both ends carry on
//! over the new path with the session, its ratchet and its queued packets untouched; on a refusal
//! the client's session ends as a dropped one always did.
//!
//! Servers verify, clients compute: the client seals the proof under its live ratchet
//! ([`seal_proof`]); the server only opens it ([`proof_opens`]). The session's resume token is
//! bound inside the proof, never sent in the clear.

#[cfg(test)]
mod first_frame_tests;
pub(crate) mod frame;
pub(crate) mod heal;
pub(crate) mod heal_event;
mod holds;
mod proof;
pub(crate) mod replay;
pub(crate) mod serve;

use serde::{Deserialize, Serialize};

pub(crate) use holds::ReattachHolds;
pub(crate) use proof::{proof_opens, seal_proof};

/// What a reattach proof binds: the session it claims, and which try.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReattachBinding {
    /// The held session's CID: a server holds at most one session per CID.
    pub cid: u64,
    /// Strictly increasing per session, so a captured frame cannot be replayed.
    pub attempt: u64,
    /// The ratchet version the proof is sealed under, so a server whose latest version moved on
    /// (a rekey that crossed the drop) opens it under the same one.
    pub ratchet_version: u32,
}

/// The client's claim, as the first frame of a fresh path.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Reattach {
    pub binding: ReattachBinding,
    /// [`seal_proof`] of `binding` and the session's resume token under its live ratchet.
    pub proof: Vec<u8>,
}

/// The server took the new path under the held session.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reattached {
    /// The ratchet version the server holds, so the client knows they agree.
    pub latest_version: u32,
}

/// Why a reattach was refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReattachRefusal {
    /// No session is held for the claimed CID, or this server does not hold sessions.
    NotHeld,
    /// The session was held, but for longer than the server's `reattach_grace`.
    GraceExpired,
    /// The attempt is not above the last one this session reattached with.
    StaleAttempt,
    /// The proof does not open under the held session's ratchet and resume token.
    ProofInvalid,
}

/// The server's refusal.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReattachRefused {
    pub reason: ReattachRefusal,
}

/// The server's one answer to a [`Reattach`].
#[expect(
    variant_size_differences,
    reason = "a four-byte version against a one-byte reason: nothing to box"
)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReattachAnswer {
    Reattached(Reattached),
    Refused(ReattachRefused),
}

#[cfg(test)]
mod tests;
