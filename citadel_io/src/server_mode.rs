//! The transport capability a server is configured with, moved out of `proto_io` unchanged.

use crate::ProtocolIO;
use std::fmt::{self, Debug};

/// Capability-based server configuration.
///
/// Each variant describes a transport *capability* rather than a specific
/// protocol. The concrete transport is determined by the [`ProtocolIO`]
/// implementation (e.g. `NativeIO` maps `OrderedReliableSecure` to TLS,
/// while a future `WasmIO` would map it to WSS).
pub enum ServerMode<T: ProtocolIO> {
    /// Ordered reliable stream without transport-level encryption
    /// (TCP in native, ws:// WebSocket in WASM).
    OrderedReliable(T::OrderedReliableConfig),

    /// Ordered reliable stream with transport-level encryption
    /// (TLS in native, wss:// WebSocket in WASM).
    OrderedReliableSecure(T::SecureConfig),

    /// P2P-capable transport with multiplexed streams
    /// (QUIC in native, WebRTC in WASM).
    P2P(T::P2PConfig),
}

impl<T: ProtocolIO> Clone for ServerMode<T> {
    fn clone(&self) -> Self {
        match self {
            Self::OrderedReliable(c) => Self::OrderedReliable(c.clone()),
            Self::OrderedReliableSecure(c) => Self::OrderedReliableSecure(c.clone()),
            Self::P2P(c) => Self::P2P(c.clone()),
        }
    }
}

impl<T: ProtocolIO> Debug for ServerMode<T>
where
    T::OrderedReliableConfig: Debug,
    T::SecureConfig: Debug,
    T::P2PConfig: Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OrderedReliable(c) => f.debug_tuple("OrderedReliable").field(c).finish(),
            Self::OrderedReliableSecure(c) => {
                f.debug_tuple("OrderedReliableSecure").field(c).finish()
            }
            Self::P2P(c) => f.debug_tuple("P2P").field(c).finish(),
        }
    }
}
