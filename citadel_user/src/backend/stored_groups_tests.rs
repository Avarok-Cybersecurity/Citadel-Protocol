//! Control: return the plaintext group's length instead of the sealed one's, and the first two
//! cases go red.

use super::{from_record, sealed_group_len, to_record};
use crate::serialization::SyncIO;
use citadel_crypt::revfs_seal::sealed_len;
use citadel_crypt::scramble::streaming_crypt_scrambler::DEFAULT_BYTES_PER_GROUP as GROUP;
use citadel_types::crypto::SecurityLevel;
use citadel_types::proto::{ObjectId, TransferType, VirtualObjectMetadata};

const LEVEL: SecurityLevel = SecurityLevel::Reinforced;

fn stored(plaintext_length: usize, group_count: usize) -> VirtualObjectMetadata {
    VirtualObjectMetadata {
        name: "report.pdf".into(),
        date_created: String::new(),
        author: String::new(),
        plaintext_length,
        group_count,
        object_id: ObjectId(1),
        cid: 1,
        transfer_type: TransferType::RemoteEncryptedVirtualFilesystem {
            virtual_path: "/report.pdf".into(),
            security_level: LEVEL,
        },
    }
}

#[test]
fn an_object_of_many_groups_is_cut_where_it_was_sealed() {
    for (plaintext, groups) in [(GROUP + 1, 2), (2 * GROUP, 2), (2 * GROUP + 1, 3)] {
        assert_eq!(
            sealed_group_len(&stored(plaintext, groups)),
            Some(sealed_len(GROUP, LEVEL)),
            "{plaintext} bytes in {groups} groups"
        );
    }
}

/// A plaintext just under the default group is longer than it once sealed.
#[test]
fn an_object_of_one_group_is_sent_whole() {
    for plaintext in [10, GROUP - 1, GROUP] {
        assert_eq!(
            sealed_group_len(&stored(plaintext, 1)),
            Some(sealed_len(plaintext, LEVEL))
        );
    }
}

#[test]
fn a_group_size_the_metadata_does_not_name_is_not_guessed() {
    assert_eq!(sealed_group_len(&stored(2 * GROUP, 5)), None);
}

#[test]
fn a_length_no_group_can_have_is_not_believed() {
    assert_eq!(sealed_group_len(&stored(usize::MAX, 1)), None);
}

#[test]
fn an_object_that_was_never_sealed_has_no_sealed_groups() {
    let mut plain = stored(2 * GROUP, 2);
    plain.transfer_type = TransferType::FileTransfer;
    assert_eq!(sealed_group_len(&plain), None);
}

#[test]
fn a_record_names_the_length_its_object_was_stored_in() {
    let custom = stored(2 * GROUP, 5);
    let record = to_record(&custom, 1234).unwrap();
    let (metadata, group_len) = from_record(record.clone()).unwrap();
    assert_eq!(
        (metadata.object_id, group_len),
        (custom.object_id, Some(1234))
    );
    // A node from before the length was recorded still reads the metadata.
    let older = VirtualObjectMetadata::deserialize_from_owned_vector(record).unwrap();
    assert_eq!(older.group_count, 5);
}

#[test]
fn a_record_from_before_the_length_was_recorded_means_the_default_group() {
    let record = stored(GROUP + 1, 2).serialize_to_vector().unwrap();
    let (_, group_len) = from_record(record).unwrap();
    assert_eq!(group_len, Some(sealed_len(GROUP, LEVEL)));
}

/// A group of no bytes is no group to cut an object into.
#[test]
fn an_empty_object_names_no_length() {
    let record = to_record(&stored(0, 1), 0).unwrap();
    assert_eq!(from_record(record).unwrap().1, None);
}
