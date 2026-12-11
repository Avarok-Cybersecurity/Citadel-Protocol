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
