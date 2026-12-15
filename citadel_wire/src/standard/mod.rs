//! Standard Network Protocol Components
//!
//! This module provides core networking components and utilities that form the
//! foundation of the Citadel Protocol's network stack.

#[cfg(not(target_family = "wasm"))]
pub mod misc;
pub mod nat_class;
pub mod nat_identification;
#[cfg(not(target_family = "wasm"))]
pub mod quic;
#[cfg(not(target_family = "wasm"))]
pub mod quic_liveness;
pub mod quic_rebind;
#[cfg(not(target_family = "wasm"))]
pub mod socket_helpers;
#[cfg(not(target_family = "wasm"))]
pub mod stream_tuning;
#[cfg(not(target_family = "wasm"))]
pub(crate) mod stun_mappings;
#[cfg(not(target_family = "wasm"))]
pub mod tls;
#[cfg(not(target_family = "wasm"))]
pub mod trust_store;
#[cfg(not(target_family = "wasm"))]
pub mod upnp_handler;
