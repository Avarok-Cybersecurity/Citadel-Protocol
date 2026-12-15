//! The account records whose old bytes may not stay on disk once they are deleted or replaced:
//! the one table of them, and the test that each class names records an account really has.
//!
//! A record store appends a deletion or a new value and leaves the old frame dead in its log.
//! A commit that kills a record under one of these paths compacts its store before it returns
//! (`citadel_kv::Purge`), so a delete, an edit or a rekey that has succeeded has taken the old
//! bytes out of both slot files. The slot they were in is truncated, not overwritten: what the
//! storage medium keeps of freed blocks is as it was when a whole account file was rewritten.

use super::keys::RecordKey;
use std::sync::OnceLock;

/// Each class by the serde names of the path its records sit under.
pub(crate) const SENSITIVE_CLASSES: &[&[&str]] = &[
    // The byte map: the agent's conversations (in the CID-0 bucket) and every SDK value.
    &["inner", "peer_state", "byte_map"],
    // Peer records: a registration, and the username of a peer since deleted.
    &["inner", "peer_state", "mutuals"],
    // Ratchet state.
    &["inner", "crypto_session_state"],
    // Password hashes and sign-in factors.
    &["inner", "auth_store"],
    // The account's P2P signing key.
    &["inner", "p2p_signing_key"],
    // The device roster and its ratchets.
    &["inner", "devices"],
];

fn class_key(path: &[&str]) -> RecordKey {
    path.iter()
        .fold(RecordKey::account(), |key, name| key.child(name.as_bytes()))
}

/// Whether the record under `key` is in a class of [`SENSITIVE_CLASSES`]. Keys are prefix-free
/// per segment, so a class's key prefixes exactly the records under its path.
pub(crate) fn is_sensitive(key: &[u8]) -> bool {
    static PREFIXES: OnceLock<Vec<RecordKey>> = OnceLock::new();
    PREFIXES
        .get_or_init(|| SENSITIVE_CLASSES.iter().map(|path| class_key(path)).collect())
        .iter()
        .any(|prefix| key.starts_with(prefix.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::{class_key, is_sensitive, SENSITIVE_CLASSES};
    use crate::backend::kv::keys::RecordKey;
    use crate::backend::kv::records_ser::to_records;
    use crate::serialization::SyncIO;
    use citadel_crypt::ratchets::stacked::StackedRatchet;

    type Account = crate::client_account::ClientNetworkAccount<StackedRatchet, StackedRatchet>;
    const FIXTURE: &[u8] = include_bytes!("../../../tests/fixtures/cnac-before-signing-key.bin");

    /// A renamed field would leave its class matching nothing, and its old bytes on disk.
    #[test]
    fn every_class_names_records_an_account_has() {
        let account = Account::deserialize_from_vector(FIXTURE).expect("the fixture loads");
        let records = to_records(&account).unwrap();
        for path in SENSITIVE_CLASSES {
            let key = class_key(path);
            let named = records.keyed.contains(&key)
                || records
                    .entries
                    .iter()
                    .any(|(record, _)| record.as_bytes().starts_with(key.as_bytes()));
            assert!(named, "{path:?} names no record");
            assert!(is_sensitive(key.as_bytes()), "{path:?}");
        }
        let field = |name: &str| RecordKey::account().child(b"inner").child(name.as_bytes());
        for plain in ["cid", "creation_date", "adjacent_nac"] {
            assert!(!is_sensitive(field(plain).as_bytes()), "{plain}");
        }
        assert!(!is_sensitive(RecordKey::meta("migrated").as_bytes()));
    }
}
