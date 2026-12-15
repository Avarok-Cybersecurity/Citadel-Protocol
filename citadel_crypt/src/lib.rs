//! # Citadel Cryptographic Core (citadel_crypt)
//!
//! A comprehensive cryptographic framework providing secure communication primitives for the Citadel Protocol.
//! This crate serves as the cryptographic backbone, implementing various security mechanisms including
//! post-quantum cryptography, perfect forward secrecy, and anti-replay protection.
//!
//! ## Features
//!
//! * **Post-Quantum Security**: Integration with quantum-resistant cryptographic algorithms
//! * **Perfect Forward Secrecy**: Implemented through stacked ratchet mechanisms
//! * **Secure Memory Management**: Zero-copy secure buffer implementations for sensitive data
//! * **Entropy Management**: Sophisticated entropy banking system for secure key derivation
//! * **Network Security**: Packet vectorization and port scrambling for enhanced communication security
//! * **FCM (Forward Chain Messaging)**: Cryptographic primitives for secure message forwarding
//! * **Argon2 Integration**: Memory-hard key derivation with auto-tuning capabilities
//!
//! ## Important Notes
//!
//! * All cryptographic operations are designed to be thread-safe and memory-efficient
//! * The crate implements defense-in-depth with multiple layers of security
//! * Zero-copy operations are used where possible to minimize exposure of sensitive data
//! * Automatic memory zeroing is implemented for sensitive data structures
//!
//! ## Related Components
//!
//! * `citadel_pqcrypto`: Post-quantum cryptographic primitives
//! * `citadel_types`: Common type definitions used across the Citadel Protocol
//! * `citadel_wire`: Network protocol implementation
//!

#![deny(
    trivial_numeric_casts,
    unused_extern_crates,
    unused_import_braces,
    variant_size_differences,
    unused_features,
    unused_results
)]

/// Convenient imports for external use
pub mod prelude {
    pub use ::async_trait::async_trait;

    pub use citadel_pqcrypto::constructor_opts::ConstructorOpts;
    pub use citadel_pqcrypto::{bytes_in_place::EzBuffer, PostQuantumContainer};

    pub use crate::misc::CryptError;
    pub use crate::packet_vector::PacketVector;
    pub use crate::ratchets::entropy_bank::EntropyBank;
    pub use crate::scramble::streaming_crypt_scrambler::FixedSizedSource;
    pub use crate::toolset::Toolset;
    pub use citadel_types::crypto::SecBuffer;
    pub use citadel_types::crypto::SecurityLevel;
}

/// For argon-related functionality
pub mod argon;
/// An abstraction binding the entropy_bank and the PQC
pub mod endpoint_crypto_container;
/// Error type
pub mod misc;
/// For endowing packets with coordinates
pub mod packet_vector;

/// Random identifiers drawn from the thread CSPRNG, with no system call per identifier
pub mod random_id;
/// Contains the cryptographic primitives for handling FCM interactions on the network
pub mod ratchets;
/// Seals RE-VFS objects under the account's own key, which no server holds
pub mod revfs_seal;
/// Contains the subroutines for network-related functionality
pub mod scramble;
/// For secure byte handling
pub mod secure_buffer;

pub mod sync_toggle;
/// Provides entropy_bank management, update, and versioning. This is what's exposed to the citadel_user api. The entropy_banks themselves are abstracted beneath
pub mod toolset;

/// For secure messaging with concurrent ratcheting operations
pub mod messaging;
pub mod ordered_channel;

/// Re-export `init_thread_pool` for WASM parallel crypto via Web Workers.
///
/// Call this once at startup before any encryption operations when using
/// the `wasm-threads` feature. Requires Cross-Origin Isolation headers
/// (COOP/COEP) in the browser.
#[cfg(feature = "wasm-threads")]
pub use wasm_bindgen_rayon::init_thread_pool;
