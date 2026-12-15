//! The shipped Argon2id cost and the floor no stored hash may fall below.

use super::argon_container::ArgonSettings;

// One profile for every build: parameters stored with an account outlive the binary that chose
// them, so a debug-built node must not mint weaker hashes than a release one. A node that wants
// cheaper hashing (a test node) passes its settings explicitly.
pub(crate) const DEFAULT_LANES: u32 = 8;
pub const DEFAULT_HASH_LENGTH: u32 = 32;
pub(crate) const DEFAULT_MEM_COST: u32 = 1024 * 64;
pub(crate) const DEFAULT_TIME_COST: u32 = 10;

/// The weakest Argon2id parameters a stored password hash should keep: OWASP's minimum
/// (19 MiB, 2 passes, 1 lane). A login that verifies against a weaker stored hash replaces it.
pub const ARGON_FLOOR_MEM_COST: u32 = 19 * 1024;
/// See [`ARGON_FLOOR_MEM_COST`].
pub const ARGON_FLOOR_TIME_COST: u32 = 2;
/// See [`ARGON_FLOOR_MEM_COST`].
pub const ARGON_FLOOR_LANES: u32 = 1;

impl ArgonSettings {
    /// Whether these parameters are at least [`ARGON_FLOOR_MEM_COST`], [`ARGON_FLOOR_TIME_COST`]
    /// and [`ARGON_FLOOR_LANES`], and produce a hash of at least [`DEFAULT_HASH_LENGTH`] bytes.
    pub fn meets_floor(&self) -> bool {
        self.mem_cost >= ARGON_FLOOR_MEM_COST
            && self.time_cost >= ARGON_FLOOR_TIME_COST
            && self.lanes >= ARGON_FLOOR_LANES
            && self.hash_length >= DEFAULT_HASH_LENGTH
    }
}

#[derive(Debug, Clone)]
pub struct ArgonDefaultServerSettings {
    pub lanes: u32,
    pub hash_length: u32,
    pub mem_cost: u32,
    pub time_cost: u32,
    pub secret: Vec<u8>,
}

impl From<ArgonDefaultServerSettings> for ArgonSettings {
    fn from(settings: ArgonDefaultServerSettings) -> Self {
        // AD gets created when deriving a new settings container for the specific user during registration
        Self::new_gen_salt(
            vec![],
            settings.lanes,
            settings.hash_length,
            settings.mem_cost,
            settings.time_cost,
            settings.secret,
        )
    }
}

impl Default for ArgonDefaultServerSettings {
    fn default() -> Self {
        Self {
            lanes: DEFAULT_LANES,
            hash_length: DEFAULT_HASH_LENGTH,
            mem_cost: DEFAULT_MEM_COST,
            time_cost: DEFAULT_TIME_COST,
            secret: vec![],
        }
    }
}
