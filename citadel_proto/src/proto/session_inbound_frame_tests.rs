//! The per-frame future's size: allocated and moved into the inbound `FuturesUnordered` once per
//! frame, so growth here is paid by every message.

use super::{handle_frame, InboundContext, InboundFrame};
use crate::proto::misc::native_io::NativeIO;
use citadel_crypt::ratchets::stacked::StackedRatchet;
use std::future::Future;

/// The largest the per-frame future may be. It was 9.4 KB while `process_raw_packet` carried
/// every handler's state inline; boxing the rarely taken ones brought it under this.
const MAX_FRAME_FUTURE_BYTES: usize = 1024;

/// The size of the future `handler` returns, without making one.
fn future_size<A, B, F: Future>(_handler: &impl Fn(A, B) -> F) -> usize {
    std::mem::size_of::<F>()
}

#[test]
fn a_frame_s_future_stays_small() {
    let size = future_size::<&InboundContext<'static, StackedRatchet, NativeIO>, InboundFrame, _>(
        &handle_frame::<StackedRatchet, NativeIO>,
    );
    println!("per-frame future: {size} bytes");
    assert!(
        size <= MAX_FRAME_FUTURE_BYTES,
        "the per-frame future is {size} bytes, over {MAX_FRAME_FUTURE_BYTES}"
    );
}
