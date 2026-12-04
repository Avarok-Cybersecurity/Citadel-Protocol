//! Reattach: a new path, the same seal (`ROBUST-CONNECTION-MANAGER.md` §5.2).
//!
//! When a managed C2S link drops, both ends keep the sealed session: the server for its
//! `reattach_grace`, the client while it heals. The client dials a fresh path and sends a
//! [`Reattach`] as that path's first frame ([`frame`]); the server checks it against the session it
//! holds ([`ReattachHolds`]) and answers [`ReattachAnswer`]. On `Reattached` both ends carry on
//! over the new path with the session, its ratchet and its queued packets untouched, each first
//! sending again what the other end had not received (`proto::link::journal`); on a refusal the
//! client's session ends as a dropped one always did.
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
    /// How many of the session's frames the client has received: the server sends again every
    /// frame after them (`proto::link::journal`). Bound in the proof, so it cannot be altered.
    pub received: u64,
    /// The client's own journal: it can send again every frame after any count from
    /// `resend_floor` to `sent`. A server whose count falls outside refuses with
    /// [`ReattachRefusal::JournalOverflow`].
    pub resend_floor: u64,
    pub sent: u64,
    /// A rekey round was abandoned on the client while its stream was down
    /// ([`ReattachRefusal::RekeyAbandoned`]).
    pub rekey_abandoned: bool,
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
    /// How many of the session's frames the server has received: the client sends again every
    /// frame after them.
    pub received: u64,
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
    /// A journal no longer holds every frame the other end lacks: they cannot all be sent again.
    /// Variants are appended, never reordered: a 0.12.9 client reads `NotHeld` by its index.
    JournalOverflow,
    /// A rekey round was abandoned on one end while its stream was down; the other end may still
    /// finish it, which would leave the two a key version apart.
    RekeyAbandoned,
}

/// The server's refusal.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReattachRefused {
    pub reason: ReattachRefusal,
}

/// The server's one answer to a [`Reattach`].
#[expect(
    variant_size_differences,
    reason = "a version and a count against a one-byte reason: nothing to box"
)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReattachAnswer {
    Reattached(Reattached),
    Refused(ReattachRefused),
}

#[cfg(test)]
mod frame_v1_tests;
#[cfg(test)]
mod tests;
