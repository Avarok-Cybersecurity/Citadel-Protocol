//! Accounting for TURN allocations not yet released, so a stopping process can wait for its
//! releases (Refresh with LIFETIME 0) to reach the relay instead of leaving them to expire.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

/// How long a release (Refresh with LIFETIME 0) may take before the allocation is left to expire.
pub const TURN_RELEASE_TIMEOUT: Duration = Duration::from_secs(2);

/// Allocations in this process not yet released: allocated, or dropped with the release still on
/// its way to the server.
static UNRELEASED: AtomicUsize = AtomicUsize::new(0);

/// Waits until every allocation this process made is released, or `limit` passes; `true` when
/// none is left. A process stopping calls this after ending its sessions, since a release still
/// in flight dies with the runtime and leaves the allocation held on the relay until it expires.
pub async fn all_turn_allocations_released(limit: Duration) -> bool {
    let wait = async {
        while UNRELEASED.load(Ordering::Acquire) > 0 {
            citadel_io::time::sleep(Duration::from_millis(20)).await;
        }
    };
    citadel_io::time::timeout(limit, wait).await.is_ok()
}

#[cfg(not(target_family = "wasm"))]
pub(super) fn allocated() {
    UNRELEASED.fetch_add(1, Ordering::AcqRel);
}

#[cfg(not(target_family = "wasm"))]
pub(super) fn released() {
    UNRELEASED.fetch_sub(1, Ordering::AcqRel);
}

#[cfg(all(test, not(target_family = "wasm")))]
mod tests {
    use super::*;
    use citadel_io::tokio;

    // Each test runs in a process of its own under nextest, and these are the only ones in this
    // crate's unit tests that move the counter, so they serialize on a lock to share it here too.
    static COUNTER: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[tokio::test]
    async fn the_wait_ends_once_the_last_release_is_in() {
        let _counter = COUNTER.lock().await;
        assert!(
            all_turn_allocations_released(Duration::ZERO).await,
            "none made"
        );
        allocated();
        allocated();
        let releases = tokio::spawn(async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            released();
            tokio::time::sleep(Duration::from_millis(50)).await;
            released();
        });
        assert!(all_turn_allocations_released(TURN_RELEASE_TIMEOUT).await);
        releases.await.unwrap();
    }

    #[tokio::test]
    async fn the_wait_gives_up_at_its_limit_while_one_is_unreleased() {
        let _counter = COUNTER.lock().await;
        allocated();
        let started = std::time::Instant::now();
        assert!(!all_turn_allocations_released(Duration::from_millis(100)).await);
        assert!(
            started.elapsed() < TURN_RELEASE_TIMEOUT,
            "bounded by its limit"
        );
        released();
        assert!(all_turn_allocations_released(Duration::ZERO).await);
    }
}
