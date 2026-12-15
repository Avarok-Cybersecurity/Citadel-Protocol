//! Threading Model Abstraction
//!
//! Provides standalone functions for multi-threaded vs single-threaded dispatch
//! with `cfg`-based internal selection. The `multi-threaded` feature determines
//! whether futures are spawned on the runtime (`rt.spawn`) or run within a
//! `LocalSet` (`localset.run_until`).
//!
//! All cfg-gates for the threading model are concentrated in this module so
//! the kernel layer (executor, node) remains feature-agnostic.

use crate::error::NetworkError;
use crate::kernel::kernel_executor::LocalSet;
use crate::kernel::{RuntimeFuture, RuntimeHandle};

/// Create a `LocalSet` if running in single-threaded mode.
///
/// On multi-threaded: returns `None` (futures are spawned on the runtime).
/// On single-threaded: returns `Some(LocalSet::new())` (futures run in a local set).
pub(crate) fn create_localset() -> Option<LocalSet> {
    #[cfg(any(not(feature = "multi-threaded"), target_arch = "wasm32"))]
    {
        Some(citadel_io::tokio::task::LocalSet::new())
    }

    #[cfg(all(feature = "multi-threaded", not(target_arch = "wasm32")))]
    {
        None
    }
}

/// Runs `fut` where the node's tasks can be spawned: inside `localset` when there is one, the
/// same set the node then runs in, so what `fut` spawned carries on there.
pub(crate) async fn run_in_localset<F: std::future::Future>(
    localset: Option<&LocalSet>,
    fut: F,
) -> F::Output {
    #[cfg(all(feature = "multi-threaded", not(target_arch = "wasm32")))]
    {
        let _ = localset;
        fut.await
    }

    #[cfg(any(not(feature = "multi-threaded"), target_arch = "wasm32"))]
    {
        match localset {
            Some(localset) => localset.run_until(fut).await,
            None => fut.await,
        }
    }
}

/// Run the Citadel server future concurrently with the kernel future,
/// using the appropriate mechanism for the current threading model.
///
/// On multi-threaded: spawns `server` on the runtime via `rt.spawn()`.
/// On single-threaded: runs `server` within the provided `LocalSet`.
pub(crate) async fn run_server_with_kernel(
    rt: RuntimeHandle,
    server: impl RuntimeFuture,
    kernel: impl std::future::Future<Output = Result<(), NetworkError>>,
    localset: Option<LocalSet>,
) -> Result<(), NetworkError> {
    #[cfg(all(feature = "multi-threaded", not(target_arch = "wasm32")))]
    {
        use crate::proto::misc::panic_future::ExplicitPanicFuture;
        let _ = localset;
        let server_future = ExplicitPanicFuture::new(rt.spawn(server));
        citadel_io::tokio::select! {
            ret0 = kernel => ret0,
            ret1 = server_future => ret1.map_err(|err| NetworkError::generic(err.to_string()))?
        }
    }

    #[cfg(any(not(feature = "multi-threaded"), target_arch = "wasm32"))]
    {
        #[cfg_attr(
            target_family = "wasm",
            expect(
                clippy::let_unit_value,
                reason = "the browser has no runtime handle: `rt` is `()` there"
            )
        )]
        let _ = rt;
        let localset = localset.unwrap();
        // Run the kernel INSIDE the LocalSet as well: user kernel code (and the SDK layers it
        // calls, e.g. citadel_sdk::media) must be able to `spawn_local`. Running only the server
        // inside made any spawn from a kernel closure panic with
        // "`spawn_local` called from outside of a `task::LocalSet`" (single-threaded and wasm).
        localset
            .run_until(async move {
                citadel_io::tokio::select! {
                    ret0 = kernel => ret0,
                    ret1 = server => ret1
                }
            })
            .await
    }
}
