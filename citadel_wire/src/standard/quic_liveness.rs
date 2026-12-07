//! How a direct P2P QUIC connection proves its path is alive, and when it gives the path up.
//!
//! A hole-punched path can go silent without closing. QUIC sends a keep-alive every
//! `keep_alive`; every packet the peer sends back (its acks included) resets the idle timer, and
//! a connection that hears nothing for `idle_timeout` closes. The P2P layer then demotes the
//! route to the server relay and re-sends what the dead path swallowed. These are the native
//! transport's form of the probe interval and probe/ack timeouts the session's direct-path
//! policy holds, so one config sets both the browser's probe and this.

use quinn::{IdleTimeout, TransportConfig};
use std::time::Duration;

/// The keep-alive cadence and idle timeout of a direct P2P QUIC connection.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PathLiveness {
    keep_alive: Duration,
    idle_timeout: Duration,
}

impl PathLiveness {
    /// Fails when `keep_alive` is zero or not shorter than `idle_timeout` (the path would idle
    /// out between keep-alives), or when `idle_timeout` exceeds what QUIC can encode.
    pub fn new(keep_alive: Duration, idle_timeout: Duration) -> Result<Self, anyhow::Error> {
        if keep_alive.is_zero() || keep_alive >= idle_timeout {
            anyhow::bail!(
                "a keep-alive of {keep_alive:?} cannot hold a path that idles out after {idle_timeout:?}"
            );
        }
        IdleTimeout::try_from(idle_timeout)?;
        Ok(Self {
            keep_alive,
            idle_timeout,
        })
    }

    pub fn keep_alive(&self) -> Duration {
        self.keep_alive
    }

    pub fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    pub(crate) fn apply(&self, transport: &mut TransportConfig) {
        transport.keep_alive_interval(Some(self.keep_alive));
        transport.max_idle_timeout(Some(
            IdleTimeout::try_from(self.idle_timeout).expect("checked in PathLiveness::new"),
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::PathLiveness;
    use std::time::Duration;

    const SECOND: Duration = Duration::from_secs(1);

    #[test]
    fn a_keep_alive_shorter_than_the_idle_timeout_is_accepted() {
        let liveness = PathLiveness::new(2 * SECOND, 10 * SECOND).unwrap();
        assert_eq!(liveness.keep_alive(), 2 * SECOND);
        assert_eq!(liveness.idle_timeout(), 10 * SECOND);
    }

    #[test]
    fn a_keep_alive_that_cannot_hold_the_path_is_refused() {
        assert!(PathLiveness::new(10 * SECOND, 10 * SECOND).is_err());
        assert!(PathLiveness::new(11 * SECOND, 10 * SECOND).is_err());
        assert!(PathLiveness::new(Duration::ZERO, 10 * SECOND).is_err());
    }

    #[test]
    fn an_idle_timeout_quic_cannot_encode_is_refused() {
        assert!(PathLiveness::new(SECOND, Duration::from_secs(u64::MAX / 1000)).is_err());
    }
}
