//! # citadel_kv
//!
//! A single-file, log-structured record store (two slot files, Bitcask-style) whose core is pure
//! `no_std` + `alloc` logic. Every byte of I/O goes through [`BlockIo`], so the encoding, the
//! index, recovery and the compaction policy never perform I/O themselves.
//!
//! A write appends one checksummed frame holding a whole [`Batch`] and flushes it: the cost is the
//! size of the records written, never the size of the store, and a batch is applied entirely or
//! not at all. A crash leaves at most a torn tail, which [`Store::open`] detects and truncates.
//! Compaction rewrites the live records into the other slot and switches only once the new slot is
//! durable, so a crash during it leaves the old slot in force.
//!
//! Deleting or overwriting a record leaves its old bytes in the log as a dead frame until
//! compaction. For the records a [`Purge`] covers, the commit that kills them compacts before it
//! returns, so its success means the old bytes are in neither slot. The slot they were in is
//! truncated, not overwritten: what the storage medium itself keeps of freed blocks is outside the
//! store, as it was for a whole file rewritten in place.
#![cfg_attr(not(feature = "std-fs"), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

extern crate alloc;

mod batch;
pub mod codec;
mod commit;
mod compact;
mod error;
mod index;
mod io;
mod mem_io;
mod policy;
pub mod recovery;
#[cfg(all(feature = "std-fs", any(unix, windows)))]
mod std_io;
mod store;

pub use batch::{Batch, Op};
pub use error::{Error, IoError};
pub use io::BlockIo;
pub use mem_io::MemIo;
pub use policy::{CompactionPolicy, Purge};
#[cfg(all(feature = "std-fs", any(unix, windows)))]
pub use std_io::FileSlot;
pub use store::{OpenReport, Stats, Store};
