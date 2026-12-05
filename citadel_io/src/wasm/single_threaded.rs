//! A value or future that holds JS handles, marked `Send` and `Sync` on the one thread a
//! wasm32-unknown-unknown build has.
//!
//! JS handles (`JsValue` and every web-sys type) are `!Send`. Traits shared with native code ask
//! for `Send` futures and `Send + Sync` state; in a browser build nothing can move them to another
//! thread, so the claim holds. A build with the `atomics` target feature (wasm threads) would make
//! it false, and is refused.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

#[cfg(target_feature = "atomics")]
compile_error!("SingleThreaded assumes a wasm32 build without threads");

/// `T`, usable where `Send + Sync` is asked for, on single-threaded wasm32 only.
pub struct SingleThreaded<T>(T);

// SAFETY: wasm32 without `atomics` has exactly one thread (refused above otherwise), so a value
// can never be sent to, or shared with, another.
unsafe impl<T> Send for SingleThreaded<T> {}
unsafe impl<T> Sync for SingleThreaded<T> {}

impl<T> SingleThreaded<T> {
    pub fn new(value: T) -> Self {
        Self(value)
    }

    pub fn get(&self) -> &T {
        &self.0
    }

    pub fn into_inner(self) -> T {
        self.0
    }
}

/// `future`, as a `Send` future.
pub fn single_threaded<F: Future>(future: F) -> SingleThreaded<Pin<Box<F>>> {
    SingleThreaded(Box::pin(future))
}

impl<F: Future + ?Sized> Future for SingleThreaded<Pin<Box<F>>> {
    type Output = F::Output;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.0.as_mut().poll(cx)
    }
}
