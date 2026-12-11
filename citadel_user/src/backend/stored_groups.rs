//! The groups a stored RE-VFS object is sent back in.
//!
//! An object's owner seals it group by group, and a group opens only whole. A holder must
//! therefore cut the stored bytes where the owner did: at the length of a *sealed* group, which
//! is longer than the plaintext group it holds. The object's metadata, kept beside it, says
//! enough to work that length out, so objects stored before this was done open too.

use citadel_crypt::misc::CryptError;
use citadel_crypt::revfs_seal::sealed_len;
use citadel_crypt::scramble::streaming_crypt_scrambler::{
    FixedSizedSource, ObjectSource, DEFAULT_BYTES_PER_GROUP, MAX_BYTES_PER_GROUP,
};
use citadel_types::proto::VirtualObjectMetadata;
use std::path::PathBuf;

/// The length of the object's first sealed group, which every group but the last shares, or
/// `None` for one its owner sealed in groups of a size of its own choosing: the metadata does
/// not name that size. The numbers are the owner's, so one no group can have is not believed.
pub(crate) fn sealed_group_len(metadata: &VirtualObjectMetadata) -> Option<usize> {
    let level = metadata.get_security_level()?;
    let plaintext = metadata.plaintext_length;
    let group = match metadata.group_count {
        0 | 1 if plaintext <= MAX_BYTES_PER_GROUP => plaintext,
        groups if plaintext.div_ceil(DEFAULT_BYTES_PER_GROUP) == groups => DEFAULT_BYTES_PER_GROUP,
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
