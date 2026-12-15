//! # Cryptographic Types and Utilities
//!
//! This module provides core cryptographic types and utilities for the Citadel Protocol,
//! including secure memory management, algorithm selection, and parameter configuration.
//!
//! ## Key Components
//!
//! ### Secure Memory Management
//!
//! The module provides `SecBuffer` for secure handling of sensitive data:
//!
//! ```rust
//! use citadel_types::crypto::SecBuffer;
//!
//! // Create a secure buffer
//! let mut buffer = SecBuffer::empty();
//!
//! // Work with the buffer securely
//! {
//!     let mut handle = buffer.handle();
//!     handle.extend_from_slice(b"sensitive data");
//! } // Memory is locked when handle is dropped
//! ```
//!
//! ### Cryptographic Parameters
//!
//! Configure cryptographic algorithms and security levels:
//!
//! ```rust
//! use citadel_types::crypto::{KemAlgorithm, EncryptionAlgorithm, SecurityLevel};
//!
//! // Create parameters
//! let params = KemAlgorithm::MlKem1024Fips203
//!     + EncryptionAlgorithm::ChaCha20Poly_1305;
//!
//! // Set security level
//! let level = SecurityLevel::High;
//! ```
//!
//! ### Algorithm Selection
//!
//! Supported algorithms include:
//!
//! - KEM (Key Encapsulation Mechanism)
//!   - ML-KEM (FIPS 203, formerly Kyber)
//! - Encryption
//!   - ChaCha20-Poly1305
//!   - AES-GCM
//!   - ML-KEM Hybrid Encryption
//!   - Ascon
//! - Signatures
//!   - ML-DSA-65 (FIPS 204, formerly Dilithium)
//!   - FN-DSA (FnDsa512)
//!
//! ## Security Considerations
//!
//! - All sensitive data should be stored in `SecBuffer`
//! - Use appropriate security levels for your use case
//! - Consider perfect secrecy mode for maximum security
//! - Properly handle algorithm selection based on requirements

mod level_cap;
pub use level_cap::{check_structural, LevelAboveMaximum, MaxSecurityLevel, STRUCTURAL_MAX_LEVEL};

use crate::utils::validate_crypto_params;
use packed_struct::derive::{PackedStruct, PrimitiveEnum_u8};
use packed_struct::{PackedStruct, PrimitiveEnum};
use serde::{Deserialize, Serialize};
use sha3::Digest;
use std::fmt::Debug;
use std::ops::Add;
use strum::{EnumCount, IntoEnumIterator, ParseError, VariantNames};
#[cfg(feature = "typescript")]
use ts_rs::TS;
use uuid::Uuid;

pub const LARGEST_NONCE_LEN: usize = KYBER_NONCE_LENGTH_BYTES;

pub const CHA_CHA_NONCE_LENGTH_BYTES: usize = 12;
pub const ASCON_NONCE_LENGTH_BYTES: usize = 16;
pub const AES_GCM_NONCE_LENGTH_BYTES: usize = 12;
pub const KYBER_NONCE_LENGTH_BYTES: usize = 32;

pub const KEM_ALGORITHM_COUNT: u8 = KemAlgorithm::COUNT as u8;

impl From<CryptoParameters> for u8 {
    fn from(val: CryptoParameters) -> Self {
        let bytes: [u8; 1] = val.pack().unwrap();
        bytes[0]
    }
}

pub trait AlgorithmsExt:
    strum::IntoEnumIterator + for<'a> TryFrom<&'a str> + Debug + PrimitiveEnum<Primitive = u8>
{
    fn list() -> Vec<Self> {
        Self::iter().collect()
    }

    fn try_from_str<R: AsRef<str>>(t: R) -> Result<Self, ParseError> {
        Self::try_from(t.as_ref()).map_err(|_| ParseError::VariantNotFound)
    }

    fn names() -> Vec<String> {
        Self::iter()
            .map(|r| format!("{r:?}").to_lowercase())
            .collect()
    }

    fn from_u8(input: u8) -> Option<Self> {
        Self::from_primitive(input)
    }

    fn as_u8(&self) -> u8 {
        self.to_primitive()
    }

    fn set_crypto_param(&self, params: &mut CryptoParameters);
}

/// Parameters that name `kem`, with `rhs` applied on top. Every sum that builds a
/// [`CryptoParameters`] goes through here, so none is built without its KEM being named.
fn with_kem<R: AlgorithmsExt>(kem: KemAlgorithm, rhs: R) -> CryptoParameters {
    let mut ret = CryptoParameters::from(kem);
    rhs.set_crypto_param(&mut ret);
    ret
}

mod sec_buffer;
mod sec_buffer_pool;
mod sec_buffer_serde;
pub use sec_buffer::{SecBuffer, SecureBufMutHandle};

#[derive(PackedStruct, Serialize, Deserialize, Copy, Clone, Debug)]
#[cfg_attr(feature = "typescript", derive(TS))]
#[cfg_attr(feature = "typescript", ts(export))]
#[packed_struct(bit_numbering = "msb0")]
pub struct CryptoParameters {
    #[packed_field(bits = "0..=3", ty = "enum")]
    pub encryption_algorithm: EncryptionAlgorithm,
    #[packed_field(bits = "4..=5", ty = "enum")]
    pub kem_algorithm: KemAlgorithm,
    #[packed_field(bits = "6..=7", ty = "enum")]
    pub sig_algorithm: SigAlgorithm,
}

impl CryptoParameters {
    /// Parameters naming each algorithm. There is no default: the KEM in particular is always
    /// chosen by the caller, so a sum of algorithms builds parameters only once it names one.
    ///
    /// ```
    /// use citadel_types::crypto::*;
    /// let params = KemAlgorithm::MlKem1024Fips203 + EncryptionAlgorithm::AES_GCM_256;
    /// assert_eq!(params.kem_algorithm, KemAlgorithm::MlKem1024Fips203);
    /// ```
    ///
    /// ```compile_fail
    /// use citadel_types::crypto::*;
    /// let params: CryptoParameters = EncryptionAlgorithm::AES_GCM_256 + SigAlgorithm::None;
    /// ```
    ///
    /// ```compile_fail
    /// use citadel_types::crypto::*;
    /// let params = CryptoParameters::default();
    /// ```
    pub const fn new(
        encryption_algorithm: EncryptionAlgorithm,
        kem_algorithm: KemAlgorithm,
        sig_algorithm: SigAlgorithm,
    ) -> Self {
        Self {
            encryption_algorithm,
            kem_algorithm,
            sig_algorithm,
        }
    }
}

const _: () = _compile_time_check();
#[allow(clippy::assertions_on_constants)]
const fn _compile_time_check() {
    // `CryptoParameters` packs into a single byte, but each field gets its own
    // bit range (see the `packed_field` attributes above), so the limit is
    // per-field capacity and NOT the sum of the variant counts:
    //
    //   encryption_algorithm  bits 0..=3  -> 4 bits -> 16 values
    //   kem_algorithm         bits 4..=5  -> 2 bits ->  4 values
    //   sig_algorithm         bits 6..=7  -> 2 bits ->  4 values
    //
    // The previous guard asserted `sum(COUNT) <= 8`, which happened to hold at
    // 4 + 1 + 3 = 8 and therefore rejected the addition of ANY new algorithm to
    // ANY of the three fields, even where that field had spare bits. These
    // assertions encode the actual wire layout instead.
    assert!(
        EncryptionAlgorithm::COUNT <= 16,
        "EncryptionAlgorithm exceeds its 4-bit field (bits 0..=3)"
    );
    // KEM discriminants start at 1: `0` named the removed round-3 KEM and stays unassigned.
    assert!(
        KemAlgorithm::COUNT < 4,
        "KemAlgorithm exceeds its 2-bit field (bits 4..=5)"
    );
    assert!(
        SigAlgorithm::COUNT <= 4,
        "SigAlgorithm exceeds its 2-bit field (bits 6..=7)"
    );
}

/// Where `kem_algorithm` sits in the packed byte: bits 4..=5 in msb0 numbering.
const PACKED_KEM_SHIFT: u32 = 2;
const PACKED_KEM_MASK: u8 = 0b11;

impl TryFrom<u8> for CryptoParameters {
    type Error = crate::errors::Error;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        // A KEM this release does not run (among them the removed round-3 KEM, once `0`) is
        // refused by name before the rest of the byte is read.
        KemAlgorithm::try_from((value >> PACKED_KEM_SHIFT) & PACKED_KEM_MASK)?;
        let value: [u8; 1] = [value];
        let this: CryptoParameters = CryptoParameters::unpack(&value)
            .map_err(|err| crate::errors::Error::generic(err.to_string()))?;
        validate_crypto_params(&this)?;
        Ok(this)
    }
}

#[derive(
    Copy,
    Clone,
    Debug,
    Eq,
    PartialEq,
    Serialize,
    Deserialize,
    PrimitiveEnum_u8,
    strum::EnumString,
    strum::EnumIter,
    strum::EnumCount,
    strum_macros::VariantNames,
)]
#[cfg_attr(feature = "typescript", derive(TS))]
#[cfg_attr(feature = "typescript", ts(export))]
pub enum EncryptionAlgorithm {
    AES_GCM_256 = 0,
    ChaCha20Poly_1305 = 1,
    MlKemHybrid = 2,
    Ascon80pq = 3,
}

impl EncryptionAlgorithm {
    /// The AEAD this build proposes when its application names none: AES-256-GCM, which runs on
    /// the CPU's AES and carry-less multiply instructions, except on wasm32, which has neither and
    /// runs ChaCha20-Poly1305 about 6.6 times faster (2.16 against 14.3 µs per 1000 bytes). A
    /// session runs the suite its initiator proposes, so only what a browser node proposes changes;
    /// native nodes go on proposing AES-256-GCM to each other.
    pub const PROPOSED_BY_DEFAULT: Self = if cfg!(target_arch = "wasm32") {
        Self::ChaCha20Poly_1305
    } else {
        Self::AES_GCM_256
    };

    pub fn variants() -> Vec<String> {
        Self::VARIANTS.iter().map(|s| s.to_string()).collect()
    }
}

#[derive(
    Copy,
    Clone,
    Debug,
    Serialize,
    Deserialize,
    Eq,
    PartialEq,
    Default,
    PrimitiveEnum_u8,
    strum::EnumString,
    strum::EnumIter,
    strum::EnumCount,
    strum::FromRepr,
    strum_macros::VariantNames,
)]
#[cfg_attr(feature = "typescript", derive(TS))]
#[cfg_attr(feature = "typescript", ts(export))]
#[repr(u8)]
pub enum SecrecyMode {
    /// Fastest. Meant for high-throughput environments. Each message will attempt to get re-keyed, but if not possible, will use the most recent symmetrical key
    #[default]
    BestEffort,
    /// Slowest, but ensures each packet gets encrypted with a unique symmetrical key
    Perfect,
}

impl SecrecyMode {
    pub fn variants() -> Vec<String> {
        Self::VARIANTS.iter().map(|s| s.to_string()).collect()
    }
}

impl TryFrom<u8> for SecrecyMode {
    type Error = crate::errors::Error;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        if let Some(ret) = Self::from_repr(value) {
            Ok(ret)
        } else {
            Err(citadel_io::error!(
                citadel_io::ErrorCode::CryptoParamEnumCastFailed,
                value,
                "SecrecyMode"
            ))
        }
    }
}

#[derive(
    Copy,
    Clone,
    Debug,
    Eq,
    PartialEq,
    Serialize,
    Deserialize,
    PrimitiveEnum_u8,
    strum::EnumString,
    strum::EnumIter,
    strum::EnumCount,
    strum::FromRepr,
    strum_macros::VariantNames,
)]
#[cfg_attr(feature = "typescript", derive(TS))]
#[cfg_attr(feature = "typescript", ts(export))]
#[repr(u8)]
pub enum KemAlgorithm {
    // Discriminant 0 named the round-3 Kyber KEM, which is removed: a byte or parameter naming it
    // is refused as a cast of an unknown value, never read as another KEM.
    /// ML-KEM-768 (FIPS 203) via `libcrux-ml-kem`: SHAKE internals, formally
    /// verified in F* via hax, with runtime-detected AVX2/NEON backends.
    #[strum(ascii_case_insensitive)]
    MlKem768Fips203 = 1,
    /// ML-KEM-1024 (FIPS 203) via `libcrux-ml-kem`. Category 5 parameter set.
    #[strum(ascii_case_insensitive)]
    MlKem1024Fips203 = 2,
}

impl KemAlgorithm {
    pub fn variants() -> Vec<String> {
        Self::VARIANTS.iter().map(|s| s.to_string()).collect()
    }
}

impl TryFrom<u8> for KemAlgorithm {
    type Error = crate::errors::Error;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        if let Some(ret) = Self::from_repr(value) {
            Ok(ret)
        } else {
            Err(citadel_io::error!(
                citadel_io::ErrorCode::CryptoParamEnumCastFailed,
                value,
                "KemAlgorithm"
            ))
        }
    }
}

#[derive(
    Default,
    Serialize,
    Deserialize,
    Copy,
    Clone,
    Debug,
    Eq,
    PartialEq,
    PrimitiveEnum_u8,
    strum::EnumString,
    strum::EnumIter,
    strum::EnumCount,
    strum::FromRepr,
    strum_macros::VariantNames,
)]
#[cfg_attr(feature = "typescript", derive(TS))]
#[cfg_attr(feature = "typescript", ts(export))]
#[repr(u8)]
pub enum SigAlgorithm {
    #[default]
    None = 0,
    MlDsa65 = 1,
    FnDsa512 = 2,
}

impl SigAlgorithm {
    pub fn variants() -> Vec<String> {
        Self::VARIANTS.iter().map(|s| s.to_string()).collect()
    }
}

impl TryFrom<u8> for SigAlgorithm {
    type Error = crate::errors::Error;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        if let Some(ret) = Self::from_repr(value) {
            Ok(ret)
        } else {
            Err(citadel_io::error!(
                citadel_io::ErrorCode::CryptoParamEnumCastFailed,
                value,
                "SigAlgorithm"
            ))
        }
    }
}

/// Provides the enumeration for all security levels
#[derive(
    Serialize,
    Deserialize,
    Copy,
    Clone,
    Debug,
    Default,
    strum::EnumString,
    strum::EnumIter,
    strum::EnumCount,
)]
#[cfg_attr(feature = "typescript", derive(TS))]
#[cfg_attr(feature = "typescript", ts(export))]
pub enum SecurityLevel {
    #[default]
    Standard,
    Reinforced,
    High,
    Ultra,
    Extreme,
    Custom(u8),
}

impl SecurityLevel {
    pub fn variants() -> Vec<Self> {
        Self::iter().collect()
    }

    /// Returns byte representation of self
    pub fn value(self) -> u8 {
        match self {
            SecurityLevel::Standard => 0,
            SecurityLevel::Reinforced => 1,
            SecurityLevel::High => 2,
            SecurityLevel::Ultra => 3,
            SecurityLevel::Extreme => 4,
            SecurityLevel::Custom(val) => val,
        }
    }

    /// Possibly returns the security_level given an input value
    pub fn for_value(val: usize) -> Option<Self> {
        Some(SecurityLevel::from(u8::try_from(val).ok()?))
    }
}

impl From<u8> for SecurityLevel {
    fn from(val: u8) -> Self {
        match val {
            0 => SecurityLevel::Standard,
            1 => SecurityLevel::Reinforced,
            2 => SecurityLevel::High,
            3 => SecurityLevel::Ultra,
            4 => SecurityLevel::Extreme,
            n => SecurityLevel::Custom(n),
        }
    }
}

#[derive(Serialize, Deserialize, Copy, Clone, Debug, Default)]
#[cfg_attr(feature = "typescript", derive(TS))]
#[cfg_attr(feature = "typescript", ts(export))]
pub enum HeaderObfuscatorSettings {
    #[default]
    /// Disables header obfuscation (default)
    Disabled,
    /// Enables header obfuscation to help mitigate some deep packet inspection techniques using a pseudorandom key
    Enabled,
    /// Enables header obfuscation with a specific key. This value must be symmetric between both endpoints, otherwise the obfuscation will fail
    EnabledWithKey(u128),
}

impl From<u128> for HeaderObfuscatorSettings {
    fn from(val: u128) -> Self {
        HeaderObfuscatorSettings::EnabledWithKey(val)
    }
}

impl From<bool> for HeaderObfuscatorSettings {
    fn from(value: bool) -> Self {
        if value {
            HeaderObfuscatorSettings::Enabled
        } else {
            HeaderObfuscatorSettings::Disabled
        }
    }
}

impl From<Uuid> for HeaderObfuscatorSettings {
    fn from(value: Uuid) -> Self {
        HeaderObfuscatorSettings::EnabledWithKey(value.as_u128())
    }
}

impl AlgorithmsExt for KemAlgorithm {
    fn set_crypto_param(&self, params: &mut CryptoParameters) {
        params.kem_algorithm = *self;
    }
}

impl AlgorithmsExt for EncryptionAlgorithm {
    fn set_crypto_param(&self, params: &mut CryptoParameters) {
        params.encryption_algorithm = *self;
    }
}

impl AlgorithmsExt for SigAlgorithm {
    fn set_crypto_param(&self, params: &mut CryptoParameters) {
        params.sig_algorithm = *self;
    }
}

impl<R: AlgorithmsExt> Add<R> for KemAlgorithm {
    type Output = CryptoParameters;

    fn add(self, rhs: R) -> Self::Output {
        with_kem(self, rhs)
    }
}

impl Add<KemAlgorithm> for EncryptionAlgorithm {
    type Output = CryptoParameters;

    fn add(self, kem: KemAlgorithm) -> Self::Output {
        with_kem(kem, self)
    }
}

impl Add<KemAlgorithm> for SigAlgorithm {
    type Output = CryptoParameters;

    fn add(self, kem: KemAlgorithm) -> Self::Output {
        with_kem(kem, self)
    }
}

impl<R: AlgorithmsExt> Add<R> for CryptoParameters {
    type Output = CryptoParameters;

    fn add(mut self, rhs: R) -> Self::Output {
        rhs.set_crypto_param(&mut self);
        self
    }
}

impl Default for EncryptionAlgorithm {
    fn default() -> Self {
        Self::PROPOSED_BY_DEFAULT
    }
}

impl From<KemAlgorithm> for CryptoParameters {
    fn from(kem: KemAlgorithm) -> Self {
        CryptoParameters::new(EncryptionAlgorithm::default(), kem, SigAlgorithm::default())
    }
}

#[cfg(test)]
mod test {
    use crate::crypto::SecBuffer;

    /// Native nodes keep proposing AES-256-GCM (to each other and to browser nodes); only a wasm32
    /// build proposes ChaCha20-Poly1305 (see `citadel_sdk/tests/wasm_crypto.rs`).
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn native_builds_propose_aes_gcm() {
        use crate::crypto::{CryptoParameters, EncryptionAlgorithm, KemAlgorithm};
        assert_eq!(
            EncryptionAlgorithm::default(),
            EncryptionAlgorithm::AES_GCM_256
        );
        let params = CryptoParameters::from(KemAlgorithm::MlKem1024Fips203);
        assert_eq!(
            params.encryption_algorithm,
            EncryptionAlgorithm::AES_GCM_256
        );
    }

    #[test]
    fn test_secbuffer_cmp_same() {
        let a = SecBuffer::from("Hello");
        let b = SecBuffer::from("Hello");
        assert_eq!(a, b);
    }

    #[test]
    fn test_secbuffer_cmp_diff() {
        let a = SecBuffer::from("Hello");
        let b = SecBuffer::from("World");
        assert_ne!(a, b);
    }

    #[test]
    fn test_secbuffer_cmp_diff2() {
        let a = SecBuffer::from("Hello");
        let b = SecBuffer::from("World................");
        assert_ne!(a, b);
    }

    #[test]
    fn test_secbuffer_cmp_diff3() {
        let a = SecBuffer::from("Hello................");
        let b = SecBuffer::from("World");
        assert_ne!(a, b);
    }
}

#[derive(Default, Clone, Eq, PartialEq, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "typescript", derive(TS))]
#[cfg_attr(feature = "typescript", ts(export))]
pub struct PreSharedKey {
    passwords: Vec<Vec<u8>>,
}

impl PreSharedKey {
    /// Adds a password to the session password list. Both connecting nodes
    /// must have matching passwords in order to establish a connection.
    /// Note: The password is hashed using SHA-256 before being added to the list to increase security.
    pub fn add_password<T: AsRef<[u8]>>(mut self, password: T) -> Self {
        let mut hasher = sha3::Sha3_256::default();
        hasher.update(password.as_ref());
        self.passwords.push(hasher.finalize().to_vec());
        self
    }
}

impl AsRef<[Vec<u8>]> for PreSharedKey {
    fn as_ref(&self) -> &[Vec<u8>] {
        &self.passwords
    }
}

/// Each password's hash is wiped when the key drops.
impl Drop for PreSharedKey {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.passwords
            .iter_mut()
            .for_each(|password| password.zeroize());
    }
}

impl zeroize::ZeroizeOnDrop for PreSharedKey {}

impl<T: AsRef<[u8]>> From<T> for PreSharedKey {
    fn from(password: T) -> Self {
        PreSharedKey::default().add_password(password)
    }
}

#[cfg(test)]
mod coverage_extra {
    use super::*;
    use crate::errors::ErrorCode;

    #[test]
    fn sec_buffer_construct_len_and_mutate() {
        assert!(SecBuffer::empty().is_empty());
        assert_eq!(SecBuffer::empty().len(), 0);
        let mut b = SecBuffer::with_capacity(16);
        assert!(b.is_empty());
        b.reserve(32);
        {
            let mut h = b.handle();
            h.extend_from_slice(b"abc");
        }
        assert_eq!(b.len(), 3);
        assert!(!b.is_empty());
        assert_eq!(b.as_ref(), b"abc");
        b.as_mut()[0] = b'A';
        assert_eq!(b.as_ref(), b"Abc");
        assert_eq!(b.clone().into_buffer().as_ref(), b"Abc");
    }

    #[test]
    fn sec_buffer_from_impls_and_serde() {
        assert_eq!(SecBuffer::from(vec![1u8, 2, 3]).as_ref(), &[1, 2, 3]);
        assert_eq!(SecBuffer::from(&[4u8, 5][..]).as_ref(), &[4, 5]);
        assert_eq!(SecBuffer::from("hi").as_ref(), b"hi");
        assert_eq!(
            SecBuffer::from(bytes::BytesMut::from(&b"x"[..])).as_ref(),
            b"x"
        );
        assert_eq!(
            SecBuffer::from(bytes::Bytes::from_static(b"y")).as_ref(),
            b"y"
        );
        // Debug must not leak contents
        assert!(!format!("{:?}", SecBuffer::from("secret")).contains("secret"));
        // serde round-trip
        let original = SecBuffer::from("payload");
        let bytes = bincode::serialize(&original).unwrap();
        let back: SecBuffer = citadel_io::decode::deserialize(&bytes).unwrap();
        assert_eq!(back.as_ref(), b"payload");
    }

    #[test]
    fn crypto_param_enums_variants_and_try_from() {
        assert!(!EncryptionAlgorithm::variants().is_empty());
        assert!(!SecrecyMode::variants().is_empty());
        assert!(!KemAlgorithm::variants().is_empty());
        assert!(!SigAlgorithm::variants().is_empty());

        // valid discriminant 0 round-trips; 255 is rejected for each enum
        assert!(SecrecyMode::try_from(0).is_ok());
        assert!(SecrecyMode::try_from(255).is_err());
        assert!(KemAlgorithm::try_from(1).is_ok());
        assert!(KemAlgorithm::try_from(255).is_err());
        assert_eq!(SigAlgorithm::try_from(1).unwrap(), SigAlgorithm::MlDsa65);
        assert!(SigAlgorithm::try_from(255).is_err());
    }

    #[test]
    fn security_level_value_for_value_and_from() {
        assert!(!SecurityLevel::variants().is_empty());
        assert_eq!(SecurityLevel::Standard.value(), 0);
        assert_eq!(SecurityLevel::from(0u8).value(), 0);
        assert!(SecurityLevel::for_value(0).is_some());
        // Custom catch-all for large values
        assert_eq!(SecurityLevel::from(200u8).value(), 200);
    }

    #[test]
    fn crypto_parameters_u8_roundtrip() {
        for kem in KemAlgorithm::list() {
            let params = kem + EncryptionAlgorithm::AES_GCM_256;
            let byte: u8 = params.into();
            assert_eq!(
                (byte >> PACKED_KEM_SHIFT) & PACKED_KEM_MASK,
                kem as u8,
                "{kem:?} sits where the refusal reads it"
            );
            let back = CryptoParameters::try_from(byte).unwrap();
            assert_eq!(u8::from(back), byte);
        }
    }

    /// The removed round-3 KEM was `0`. Neither the enum nor a parameter byte reads `0` as any
    /// KEM: both refuse it as a cast of an unknown value into `KemAlgorithm`.
    #[test]
    fn the_removed_kem_is_refused_by_name() {
        let refusal = KemAlgorithm::try_from(0).unwrap_err();
        assert_eq!(refusal.code(), ErrorCode::CryptoParamEnumCastFailed);
        assert!(KemAlgorithm::from_u8(0).is_none());

        let valid: u8 = (KemAlgorithm::MlKem1024Fips203 + EncryptionAlgorithm::AES_GCM_256).into();
        let naming_the_removed_kem = valid & !(PACKED_KEM_MASK << PACKED_KEM_SHIFT);
        let refusal = CryptoParameters::try_from(naming_the_removed_kem).unwrap_err();
        assert_eq!(refusal.code(), ErrorCode::CryptoParamEnumCastFailed);
        assert!(refusal.to_string().contains("KemAlgorithm"), "{refusal}");

        // The control: the same byte naming a KEM this release runs is read.
        let naming_ml_kem_768 =
            naming_the_removed_kem | ((KemAlgorithm::MlKem768Fips203 as u8) << PACKED_KEM_SHIFT);
        assert_eq!(
            CryptoParameters::try_from(naming_ml_kem_768)
                .unwrap()
                .kem_algorithm,
            KemAlgorithm::MlKem768Fips203
        );
    }
}
