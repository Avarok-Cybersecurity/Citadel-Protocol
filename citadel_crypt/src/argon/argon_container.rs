//! # Argon2 Password Hashing Container
//!
//! This module provides a secure, asynchronous wrapper around the Argon2 password hashing
//! algorithm. It implements both client-side and server-side password handling with
//! configurable parameters and secure memory management.
//!
//! ## Features
//! - Asynchronous password hashing and verification
//! - Configurable Argon2id parameters (memory, time, parallelism)
//! - Secure memory handling with SecBuffer
//! - Automatic salt generation
//! - Support for associated data and secret keys
//! - Client and server container types
//!
//! ## Usage Example
//! ```rust
//! use citadel_crypt::argon::argon_container::{ServerArgonContainer, ArgonSettings, ClientArgonContainer, AsyncArgon};
//! use citadel_types::crypto::SecBuffer;
//!
//! async fn hash_password() {
//!     // Create settings with default parameters
//!     let settings = ArgonSettings::new_defaults(vec![1, 2, 3]); // Associated data
//!     
//!     // Create client container
//!     let client = ClientArgonContainer::from(settings);
//!     
//!     // Hash a password
//!     let password = SecBuffer::from("my_secure_password");
//!     let hashed = client.hash_insecure_input(password).await.unwrap();
//!     
//!     // Verify a password (server-side)
//!     let server_container = ServerArgonContainer::new(
//!         client.settings.clone(),
//!         hashed
//!     );
//!     
//!     let verify_result = AsyncArgon::verify(
//!         SecBuffer::from("my_secure_password"),
//!         server_container
//!     ).await.unwrap();
//! }
//! ```
//!
//! ## Important Notes
//! - Uses Argon2id variant for optimal security
//! - Memory-hard algorithm with configurable cost parameters
//! - Handles password hashing on blocking threads (native) or a host-installed executor (wasm32;
//!   see [`super::executor`])
//! - Provides secure memory zeroing through SecBuffer
//! - Supports custom associated data for domain separation
//!
//! ## Related Components
//! - [`SecBuffer`](citadel_types::crypto::SecBuffer): Secure memory management
//! - [`AsyncArgon`]: Asynchronous hashing interface
//! - [`ArgonSettings`]: Configuration parameters
//! - Argon2 password hashing algorithm

use argon2::Config;
use rand::rngs::ThreadRng;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::ops::Deref;
use std::sync::Arc;

pub use super::async_argon::{ArgonStatus, AsyncArgon};
pub use super::containers::{ArgonContainerType, ClientArgonContainer, ServerArgonContainer};
pub(crate) use super::profile::DEFAULT_MEM_COST;
pub use super::profile::{
    ArgonDefaultServerSettings, ARGON_FLOOR_LANES, ARGON_FLOOR_MEM_COST, ARGON_FLOOR_TIME_COST,
    DEFAULT_HASH_LENGTH,
};
use super::profile::{DEFAULT_LANES, DEFAULT_TIME_COST};

const ARGON_SALT_LENGTH: usize = 16;

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct ArgonSettings {
    inner: Arc<ArgonSettingsInner>,
}

impl ArgonSettings {
    pub fn new(
        ad: Vec<u8>,
        salt: Vec<u8>,
        lanes: u32,
        hash_length: u32,
        mem_cost: u32,
        time_cost: u32,
        secret: Vec<u8>,
    ) -> Self {
        Self {
            inner: Arc::new(ArgonSettingsInner {
                ad,
                salt,
                lanes,
                hash_length,
                mem_cost,
                time_cost,
                secret,
            }),
        }
    }

    /// Creates a new instance with default values and no secret
    pub fn new_defaults(ad: Vec<u8>) -> Self {
        Self::new_defaults_with_static_secret(ad, vec![])
    }

    /// Creates a new instance with default values and custom secret
    pub fn new_defaults_with_static_secret(ad: Vec<u8>, secret: Vec<u8>) -> Self {
        Self::new_gen_salt(
            ad,
            DEFAULT_LANES,
            DEFAULT_HASH_LENGTH,
            DEFAULT_MEM_COST,
            DEFAULT_TIME_COST,
            secret,
        )
    }

    /// Takes the internal config, then
    pub fn derive_new_with_custom_ad(&self, ad: Vec<u8>) -> Self {
        Self::new_gen_salt(
            ad,
            self.lanes,
            self.hash_length,
            self.mem_cost,
            self.time_cost,
            self.secret.clone(),
        )
    }

    pub fn new_gen_salt(
        ad: Vec<u8>,
        lanes: u32,
        hash_length: u32,
        mem_cost: u32,
        time_cost: u32,
        secret: Vec<u8>,
    ) -> Self {
        Self::new(
            ad,
            Self::generate_salt().to_vec(),
            lanes,
            hash_length,
            mem_cost,
            time_cost,
            secret,
        )
    }

    fn generate_salt() -> [u8; ARGON_SALT_LENGTH] {
        let mut rng = ThreadRng::default();
        let mut salt: [u8; ARGON_SALT_LENGTH] = Default::default();
        rng.fill(&mut salt);
        salt
    }
}

impl Deref for ArgonSettings {
    type Target = ArgonSettingsInner;

    fn deref(&self) -> &Self::Target {
        self.inner.as_ref()
    }
}

#[derive(Serialize, Deserialize, Debug)]
pub struct ArgonSettingsInner {
    pub ad: Vec<u8>,
    pub salt: Vec<u8>,
    pub lanes: u32,
    pub hash_length: u32,
    pub mem_cost: u32,
    pub time_cost: u32,
    pub secret: Vec<u8>,
}

#[cfg(feature = "std")]
const THREAD_MODE: argon2::ThreadMode = argon2::ThreadMode::Parallel;

#[cfg(not(feature = "std"))]
const THREAD_MODE: argon2::ThreadMode = argon2::ThreadMode::Sequential;

impl ArgonSettings {
    /// Converts to an acceptable struct for argon2
    pub fn as_argon_config(&self) -> Config<'_> {
        Config {
            ad: self.inner.ad.as_slice(),
            hash_length: self.inner.hash_length,
            lanes: self.inner.lanes,
            mem_cost: self.inner.mem_cost,
            secret: self.inner.secret.as_slice(),
            time_cost: self.inner.time_cost,
            variant: argon2::Variant::Argon2id,
            version: argon2::Version::Version13,
            thread_mode: THREAD_MODE,
        }
    }
}

impl Default for ArgonSettings {
    fn default() -> Self {
        ArgonSettings::new_defaults(vec![])
    }
}
