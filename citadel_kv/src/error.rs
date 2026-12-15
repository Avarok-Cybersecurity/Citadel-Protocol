//! The errors of the store and of its I/O boundary.

use alloc::boxed::Box;
use alloc::string::String;
use core::fmt;

/// A failure reported by a [`crate::BlockIo`] implementation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoError {
    /// What the implementation reported, in its own words.
    pub message: String,
}

impl IoError {
    /// An error carrying `message`.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// Every way a store operation can fail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The I/O boundary failed. The store is poisoned afterwards.
    Io(IoError),
    /// An earlier I/O failure left the on-disk state unknown; reopen the store to recover it.
    Poisoned,
    /// A frame in the middle of a slot fails its checksum while a later one verifies: damage, not
    /// a torn write. Nothing is truncated; the store refuses to open.
    Corrupt {
        /// The slot holding the damaged frame.
        slot: usize,
        /// The offset of the damaged frame.
        offset: u64,
    },
    /// Neither slot holds a valid header although one of them holds data.
    NoValidSlot,
    /// A key, value or frame does not fit the format's 32-bit lengths, or a slot does not fit
    /// in memory on this target.
    TooLarge,
    /// A [`crate::CompactionPolicy`] that cannot work, with the reason.
    InvalidPolicy(&'static str),
    /// The commit is durable, but the compaction that followed it failed. The store is poisoned.
    CommittedButCompactionFailed(Box<Error>),
}

impl From<IoError> for Error {
    fn from(err: IoError) -> Self {
        Error::Io(err)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(err) => write!(f, "store I/O failed: {}", err.message),
            Error::Poisoned => f.write_str("store poisoned by an earlier I/O failure; reopen it"),
            Error::Corrupt { slot, offset } => {
                write!(f, "slot {slot} is damaged at offset {offset}")
            }
            Error::NoValidSlot => f.write_str("no slot holds a valid header, but data exists"),
            Error::TooLarge => f.write_str("a length exceeds the format's 32-bit limit"),
            Error::InvalidPolicy(why) => write!(f, "invalid compaction policy: {why}"),
            Error::CommittedButCompactionFailed(err) => {
                write!(f, "commit is durable, compaction failed: {err}")
            }
        }
    }
}
