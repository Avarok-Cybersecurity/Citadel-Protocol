//! The socket options every SDK TCP stream carries, set in one place.
//!
//! - **TCP_NODELAY**: the protocol writes small framed packets and depends on low per-message
//!   latency, so Nagle's write-coalescing only adds delay (TLS wraps the same stream).
//! - **TCP keepalive**: a path that dies silently (a NAT that drops its mapping, a Wi-Fi handoff,
//!   a peer that vanished without a RST) is otherwise noticed only by the protocol's keep-alive,
//!   after 90 s or more. The kernel's probes notice it after
//!   `TCP_KEEPALIVE_IDLE + TCP_KEEPALIVE_RETRIES × TCP_KEEPALIVE_INTERVAL` of silence (20 s), and
//!   the stream's next read fails, so the session's repath and heal start then. The probes are
//!   empty TCP segments the peer's kernel answers: no protocol packet is added, so a peer on any
//!   version is unaffected.
//! - **TCP_USER_TIMEOUT** (Linux, Android): keepalive covers an idle stream; a stream with bytes
//!   unacknowledged is covered by this instead, which drops it after the same 20 s without an ACK.

use citadel_io::tokio::net::TcpStream;
use socket2::{SockRef, TcpKeepalive};
use std::time::Duration;

/// Silence on a stream before the first keepalive probe.
pub const TCP_KEEPALIVE_IDLE: Duration = Duration::from_secs(10);
/// Between unanswered keepalive probes.
pub const TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(5);
/// Unanswered probes after which the stream is dropped.
pub const TCP_KEEPALIVE_RETRIES: u32 = 2;

/// How long a dead path goes unnoticed: the idle time and every unanswered probe.
pub const TCP_DEAD_PATH_DETECTION: Duration = Duration::from_secs(
    TCP_KEEPALIVE_IDLE.as_secs() + TCP_KEEPALIVE_INTERVAL.as_secs() * TCP_KEEPALIVE_RETRIES as u64,
);

/// Sets TCP_NODELAY, keepalive and (where the OS has it) TCP_USER_TIMEOUT on `stream`.
pub fn tune_tcp_stream(stream: &TcpStream) -> std::io::Result<()> {
    stream.set_nodelay(true)?;
    let socket = SockRef::from(stream);
    socket.set_tcp_keepalive(&keepalive())?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    socket.set_tcp_user_timeout(Some(TCP_DEAD_PATH_DETECTION))?;
    Ok(())
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "windows",
    target_os = "freebsd"
))]
fn keepalive() -> TcpKeepalive {
    TcpKeepalive::new()
        .with_time(TCP_KEEPALIVE_IDLE)
        .with_interval(TCP_KEEPALIVE_INTERVAL)
        .with_retries(TCP_KEEPALIVE_RETRIES)
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "windows",
    target_os = "freebsd"
)))]
fn keepalive() -> TcpKeepalive {
    TcpKeepalive::new().with_time(TCP_KEEPALIVE_IDLE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use citadel_io::tokio;

    async fn tuned_pair() -> (TcpStream, TcpStream) {
        let listener = crate::socket_helpers::get_tcp_listener("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (dialed, accepted) = tokio::join!(
            crate::socket_helpers::get_tcp_stream(addr, Duration::from_secs(5)),
            listener.accept()
        );
        let (accepted, _) = accepted.unwrap();
        tune_tcp_stream(&accepted).unwrap();
        (dialed.unwrap(), accepted)
    }

    #[tokio::test]
    async fn dialed_and_accepted_streams_probe_a_silent_path() {
        let (dialed, accepted) = tuned_pair().await;
        for stream in [&dialed, &accepted] {
            let socket = SockRef::from(stream);
            assert!(stream.nodelay().unwrap(), "Nagle left on");
            assert!(socket.keepalive().unwrap(), "keepalive off");
            // Windows sets the probe timings (SIO_KEEPALIVE_VALS) but has no call to read them back.
            #[cfg(not(windows))]
            assert_eq!(socket.tcp_keepalive_time().unwrap(), TCP_KEEPALIVE_IDLE);
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            {
                assert_eq!(
                    socket.tcp_keepalive_interval().unwrap(),
                    TCP_KEEPALIVE_INTERVAL
                );
                assert_eq!(
                    socket.tcp_keepalive_retries().unwrap(),
                    TCP_KEEPALIVE_RETRIES
                );
            }
            #[cfg(target_os = "linux")]
            assert_eq!(
                socket.tcp_user_timeout().unwrap(),
                Some(TCP_DEAD_PATH_DETECTION)
            );
        }
        assert!(TCP_DEAD_PATH_DETECTION <= Duration::from_secs(20));
    }
}
