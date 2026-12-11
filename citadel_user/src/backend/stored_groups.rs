//! The groups a stored RE-VFS object is sent back in.
//!
//! An object's owner seals it group by group, and a group opens only whole. A holder must
//! therefore cut the stored bytes where the owner did: at the length of a *sealed* group, which
//! is longer than the plaintext group it holds. The record kept beside the object names that
//! length. One written before it did holds the object's metadata alone, which says enough to
//! work the length out unless the owner chose a group size of its own.

use crate::misc::AccountError;
use crate::serialization::SyncIO;
use citadel_crypt::misc::CryptError;
use citadel_crypt::revfs_seal::sealed_len;
use citadel_crypt::scramble::async_source::AsyncObjectStream;
use citadel_crypt::scramble::streaming_crypt_scrambler::{
    FixedSizedSource, ObjectSource, DEFAULT_BYTES_PER_GROUP, MAX_BYTES_PER_GROUP,
};
use citadel_types::proto::VirtualObjectMetadata;
use std::path::PathBuf;

/// The record of an object stored in groups of `group_len`: its metadata, then the length. A
/// node from before the length was recorded reads the metadata and ignores what follows it.
pub(crate) fn to_record(
    metadata: &VirtualObjectMetadata,
    group_len: usize,
) -> Result<Vec<u8>, AccountError> {
    (metadata.clone(), group_len as u64).serialize_to_vector()
}

/// An object's metadata, and the length to cut it at, as its record has them.
pub(crate) fn from_record(
    record: Vec<u8>,
) -> Result<(VirtualObjectMetadata, Option<usize>), AccountError> {
    match <(VirtualObjectMetadata, u64)>::deserialize_from_vector(&record) {
        Ok((metadata, group_len)) => {
            let group_len = usize::try_from(group_len).ok().filter(|len| *len > 0);
            Ok((metadata, group_len))
        }
        Err(_) => {
            let metadata = VirtualObjectMetadata::deserialize_from_owned_vector(record)?;
            let group_len = sealed_group_len(&metadata);
            Ok((metadata, group_len))
        }
    }
}

/// The length of the object's first sealed group, which every group but the last shares, or
/// `None` for one its owner sealed in groups of a size of its own choosing: the metadata does
/// not name that size. The numbers are the owner's, so one no group can have is not believed.
fn sealed_group_len(metadata: &VirtualObjectMetadata) -> Option<usize> {
    let level = metadata.get_security_level()?;
    let plaintext = metadata.length();
    let group = match metadata.group_count {
        0 | 1 if plaintext <= MAX_BYTES_PER_GROUP as u64 => plaintext as usize,
        groups if plaintext.div_ceil(DEFAULT_BYTES_PER_GROUP as u64) == groups as u64 => {
            DEFAULT_BYTES_PER_GROUP
        }
        _ => return None,
    };
    Some(sealed_len(group, level))
}

/// A stored object, sent in groups of `group_len`.
pub(crate) struct InGroupsOf<S> {
    pub(crate) object: S,
    pub(crate) group_len: Option<usize>,
}

impl<S: ObjectSource> ObjectSource for InGroupsOf<S> {
    fn try_get_stream(&mut self) -> Result<Box<dyn FixedSizedSource>, CryptError> {
        self.object.try_get_stream()
    }

    fn try_get_async_stream(&mut self) -> Option<Result<Box<dyn AsyncObjectStream>, CryptError>> {
        self.object.try_get_async_stream()
    }

    fn get_source_name(&self) -> Result<String, CryptError> {
        self.object.get_source_name()
    }

    fn path(&self) -> Option<PathBuf> {
        self.object.path()
    }

    fn required_group_size(&self) -> Option<usize> {
        self.group_len
    }
}

#[cfg(test)]
#[path = "stored_groups_tests.rs"]
mod tests;
