//! How a server learns that a client has gone: [`KeepAlivePolicy::DEFAULT_SERVER`], or the
//! policy given to `NodeBuilder::with_server_keep_alive`.
//!
//! After [`KeepAlivePolicy::interval`] without hearing from a client, the server probes it
//! (`server_probe::PROBE`, answered at once by a client since
//! [`SERVER_LIVENESS_PROBE_SINCE`](crate::constants::SERVER_LIVENESS_PROBE_SINCE)); after
//! [`KeepAlivePolicy::timeout`] without hearing from it, the session ends. A client whose link
//! closes is released at once, whatever the policy: the stream's end ends the session.

use citadel_io::time::Duration;
use citadel_io::{error, ErrorCode, NetworkError};

/// A server's keep-alive interval and timeout. Built only by [`KeepAlivePolicy::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeepAlivePolicy {
    interval: Duration,
    timeout: Duration,
}

/// What a server does about a client it last heard from some time ago.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Liveness {
    /// Heard from within the interval.
    Heard,
    /// Silent for longer than the interval: probe it.
    Probe,
    /// Silent for longer than the timeout: the session ends.
    Gone,
}

impl KeepAlivePolicy {
    /// The policy of a server built without `NodeBuilder::with_server_keep_alive`: probe a
    /// client silent for 30 s, end its session after 90 s. The owner's choice (2026-12-02), and
    /// the one place these values are named.
    pub const DEFAULT_SERVER: Self = Self {
        interval: Duration::from_secs(30),
        timeout: Duration::from_secs(90),
    };

    /// Refused unless `interval` is not zero and is shorter than `timeout`, so a probe always has
    /// time to be answered before the session ends.
    pub fn new(interval: Duration, timeout: Duration) -> Result<Self, NetworkError> {
        if interval.is_zero() || interval >= timeout {
            return Err(error!(
                ErrorCode::KeepAlivePolicyInvalid,
                interval.as_millis(),
                timeout.as_millis()
            ));
        }
        Ok(Self { interval, timeout })
    }

    /// How long a client may be silent before it is probed; also how long the server waits
    /// before answering a client's keep-alive.
    pub fn interval(&self) -> Duration {
        self.interval
    }

    /// How long a client may be silent before its session ends.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// The timeout in nanoseconds, as the keep-alive bookkeeping counts it.
    pub(crate) fn timeout_ns(&self) -> i64 {
        i64::try_from(self.timeout.as_nanos()).unwrap_or(i64::MAX)
    }

    /// What to do about a client last heard from `silent_for_ns` ago.
    pub(crate) fn liveness(&self, silent_for_ns: i64) -> Liveness {
        let silent = Duration::from_nanos(u64::try_from(silent_for_ns).unwrap_or(0));
        if silent > self.timeout {
            Liveness::Gone
        } else if silent > self.interval {
            Liveness::Probe
        } else {
            Liveness::Heard
        }
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
#[path = "keep_alive_policy_tests.rs"]
mod tests;
