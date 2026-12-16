//! Replay Attack Prevention for Secure Communications
//!
//! This module provides protection against replay attacks in cryptographic
//! communications by tracking and validating packet identifiers (PIDs).
//!
//! # Features
//!
//! - Thread-safe packet ID generation and tracking
//! - Circular buffer for efficient history management
//! - Support for out-of-order packet delivery
//! - Protection against delayed replay attacks
//! - Automatic state reset on re-keying
//!
//! # How It Works
//!
//! 1. Each outgoing packet is assigned a unique, monotonically increasing PID
//! 2. PIDs are encrypted along with packet payloads
//! 3. Received PIDs are checked against a history window
//! 4. Duplicate or out-of-window PIDs are rejected as replay attacks
//!
//! # Examples
//!
//! ```rust
//! use citadel_pqcrypto::replay_attack_container::AntiReplayAttackContainer;
//!
//! // Create a new container
//! let container = AntiReplayAttackContainer::default();
//!
//! // Generate PID for outgoing packet
//! let pid = container.get_next_pid();
//!
//! // Check incoming packet's PID
//! if container.on_pid_received(pid) {
//!     // Process packet - it's valid
//! } else {
//!     // Reject packet - potential replay attack
//! }
//! ```
//!
//! # Security Considerations
//!
//! - Window size affects protection against out-of-order delivery
//! - PIDs must be encrypted to prevent tampering
//! - State should be reset when re-keying occurs
//! - Thread-safety is critical for concurrent access
//! - Memory usage scales with window size
//!
//! # Related Components
//!
//! - [`citadel_pqcrypto::wire`] - Wire protocol implementation
//! - [`citadel_pqcrypto::key_store`] - Key management
//! - [`citadel_types::crypto`] - Cryptographic types

use crate::replay_window::{ReplayWindow, Verdict};
use parking_lot::Mutex;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::sync::atomic::{AtomicU64, Ordering};

/// How far below the highest PID received a PID may arrive and still be accepted (once). A
/// multiple of 64: the window is a bitmap of this many bits.
pub const HISTORY_LEN: u64 = 65_536;

/// Helps ensure that each packet protected is only used once.
///
/// Every packet protected gets a unique packet ID (PID), encrypted with the plaintext. On
/// validation a PID already seen, or more than [`HISTORY_LEN`] below the highest seen, is
/// refused. Packets may arrive out of order within that window.
///
/// Several tasks seal under one key, and a packet can reach the wire after many packets sealed
/// after it (a sealer preempted between sealing and queueing, or one key shared by a stream and
/// datagrams). With a window of 1,024, a genuine packet overtaken by more than that was refused,
/// and an ordered channel waiting for it stalled for good.
pub struct AntiReplayAttackContainer {
    history: Mutex<ReplayWindow>,
    // used for getting the next unique outbound PID. Each node has a unique counter
    counter_out: AtomicU64,
}

const ORDERING: Ordering = Ordering::Relaxed;

impl AntiReplayAttackContainer {
    #[inline]
    pub fn get_next_pid(&self) -> u64 {
        self.counter_out.fetch_add(1, ORDERING)
    }

    /// Validates a received PID against the sliding anti-replay window and records it.
    ///
    /// Returns `true` if the PID is fresh (and records it), or `false` if it is a replay
    /// (already seen) or too old (more than [`HISTORY_LEN`] below the highest PID accepted).
    pub fn on_pid_received(&self, pid_received: u64) -> bool {
        match self.history.lock().accept(pid_received) {
            Verdict::Fresh => true,
            Verdict::Duplicate => {
                log::error!(target: "citadel", "[ARA] packet {pid_received} already arrived!");
                false
            }
            Verdict::BelowFloor { floor } => {
                log::error!(target: "citadel", "[ARA] out of window! Recv: {pid_received}. Floor: {floor}");
                false
            }
        }
    }

    pub fn has_tracked_packets(&self) -> bool {
        (self.counter_out.load(ORDERING) != 0) || (self.history.lock().high_water() != 0)
    }

    pub fn reset(&self) {
        self.counter_out.store(0, ORDERING);
        *self.history.lock() = ReplayWindow::default();
    }
}

impl Default for AntiReplayAttackContainer {
    fn default() -> Self {
        Self {
            history: Mutex::new(ReplayWindow::default()),
            counter_out: AtomicU64::new(0),
        }
    }
}

/// The stored form, unchanged from when the window was a set: one past the highest PID
/// accepted, the PIDs seen within the window, and the outbound counter. A container stored by
/// either form loads into the other.
#[derive(Serialize, Deserialize)]
#[serde(rename = "AntiReplayAttackContainer")]
struct Stored {
    history: (u64, Vec<u64>),
    counter_out: u64,
}

impl Serialize for AntiReplayAttackContainer {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let history = {
            let window = self.history.lock();
            (window.high_water(), window.seen().collect())
        };
        Stored {
            history,
            counter_out: self.counter_out.load(ORDERING),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for AntiReplayAttackContainer {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let Stored {
            history: (high_water, seen),
            counter_out,
        } = Stored::deserialize(deserializer)?;
        Ok(Self {
            history: Mutex::new(ReplayWindow::restore(high_water, seen)),
            counter_out: AtomicU64::new(counter_out),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{AntiReplayAttackContainer, HISTORY_LEN};

    impl AntiReplayAttackContainer {
        fn tracked(&self) -> u64 {
            self.history.lock().seen().count() as u64
        }
    }
    #[test]
    fn accepts_in_order_pids() {
        let ara = AntiReplayAttackContainer::default();
        for pid in 0..(2 * HISTORY_LEN) {
            assert!(
                ara.on_pid_received(pid),
                "in-order pid {pid} should be accepted"
            );
        }
    }

    #[test]
    fn rejects_exact_duplicates() {
        let ara = AntiReplayAttackContainer::default();
        assert!(ara.on_pid_received(5));
        assert!(!ara.on_pid_received(5), "exact replay must be rejected");
        // Other fresh pids near it still work.
        assert!(ara.on_pid_received(6));
        assert!(!ara.on_pid_received(6));
    }

    #[test]
    fn accepts_out_of_order_within_window() {
        let ara = AntiReplayAttackContainer::default();
        assert!(ara.on_pid_received(10));
        // Earlier pids within the window arrive late: still accepted exactly once.
        assert!(ara.on_pid_received(3));
        assert!(ara.on_pid_received(7));
        assert!(!ara.on_pid_received(3), "late-but-seen pid is a replay");
    }

    #[test]
    fn rejects_pids_below_window_floor() {
        let ara = AntiReplayAttackContainer::default();
        // Advance the high-water mark far ahead.
        let high = HISTORY_LEN * 4;
        assert!(ara.on_pid_received(high));
        // Anything more than HISTORY_LEN below the high-water mark has aged out and is rejected,
        // closing the delayed-replay window.
        assert!(
            !ara.on_pid_received(high - HISTORY_LEN - 1),
            "pid below the floor must be rejected"
        );
        // A pid just inside the window is still accepted.
        assert!(ara.on_pid_received(high - HISTORY_LEN + 1));
    }

    #[test]
    fn tracked_set_stays_bounded() {
        let ara = AntiReplayAttackContainer::default();
        // Feed far more than HISTORY_LEN strictly-increasing pids; the tracked set must not grow
        // without bound (the previous implementation grew unboundedly).
        for pid in 0..(HISTORY_LEN * 8) {
            assert!(ara.on_pid_received(pid));
        }
        let len = ara.tracked();
        assert!(
            len <= HISTORY_LEN + 1,
            "tracked set len {len} exceeded window bound {HISTORY_LEN}"
        );
    }

    #[test]
    fn large_forward_jump_is_bounded_and_evicts_old() {
        let ara = AntiReplayAttackContainer::default();
        assert!(ara.on_pid_received(0));
        assert!(ara.on_pid_received(1));
        // Huge jump forward: old low pids must age out of the window.
        let high = HISTORY_LEN * 100;
        assert!(ara.on_pid_received(high));
        assert!(!ara.on_pid_received(0), "pid 0 aged out after the jump");
        let len = ara.tracked();
        assert!(
            len <= HISTORY_LEN + 1,
            "tracked set len {len} not bounded after jump"
        );
    }
}
