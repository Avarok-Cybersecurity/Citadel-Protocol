//! Where the account record keeps its P2P signing key, and what reading it found.
//!
//! The key is the record's last field. A record written before the key existed ends before it,
//! and reads as having none: the account is given a key the first time one is asked for. A key
//! whose bytes are there but do not decode is different: it is replaced the same way, so the
//! account stays usable (peers see a changed key and must accept it), but never silently: the
//! decode error is kept, and replacing the key reports it at error level with the account's CID
//! (`AccountManager::p2p_signing_key`).

use crate::account_signing_key::AccountSigningKey;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The record's key, as read.
#[derive(Default)]
pub(crate) struct SigningKeySlot {
    pub(crate) key: Option<AccountSigningKey>,
    /// Why the stored key did not decode; `None` when it decoded or was never written.
    pub(crate) undecodable: Option<String>,
}

impl SigningKeySlot {
    pub(crate) fn holding(key: Option<AccountSigningKey>) -> Self {
        Self {
            key,
            undecodable: None,
        }
    }
}

/// What asking for the key did.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum KeyDrawn {
    /// The record held one.
    Held,
    /// The record was written before the key existed; one was drawn.
    ForLegacyRecord,
    /// The stored key did not decode, for this reason; a new one was drawn.
    ReplacedUndecodable(String),
}

/// The log line asking for the key warrants, if any: an error for a replaced key.
pub(crate) fn report(cid: u64, drawn: &KeyDrawn) -> Option<(log::Level, String)> {
    match drawn {
        KeyDrawn::Held => None,
        KeyDrawn::ForLegacyRecord => Some((
            log::Level::Info,
            format!("Account {cid} had no P2P signing key; drew one and saved it"),
        )),
        KeyDrawn::ReplacedUndecodable(why) => Some((
            log::Level::Error,
            format!("Account {cid}'s stored P2P signing key did not decode ({why}); drew a new one, which its peers will see as a changed key"),
        )),
    }
}

/// bincode's errors for a read past the end of the record: what a record from before the key
/// gives. Its messages are the only way to tell them from a malformed key.
pub(crate) fn is_end_of_record(why: &str) -> bool {
    why.contains("unexpected end of file") || why.contains("size limit")
}

impl Serialize for SigningKeySlot {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.key.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SigningKeySlot {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(
            match Option::<AccountSigningKey>::deserialize(deserializer) {
                Ok(key) => Self::holding(key),
                Err(err) => {
                    let why = err.to_string();
                    Self {
                        key: None,
                        undecodable: (!is_end_of_record(&why)).then_some(why),
                    }
                }
            },
        )
    }
}

#[cfg(test)]
mod tests {
    //! Control: return `None` from `report` for `ReplacedUndecodable` → the error-level test fails.
    use super::*;

    #[test]
    fn a_replaced_key_is_reported_at_error_level_with_the_cid() {
        let drawn = KeyDrawn::ReplacedUndecodable("invalid value".into());
        let (level, line) = report(42, &drawn).expect("a replaced key is reported");
        assert_eq!(level, log::Level::Error);
        assert!(
            line.contains("42") && line.contains("invalid value"),
            "{line}"
        );
        assert_eq!(report(42, &KeyDrawn::Held), None);
    }

    type Record = crate::client_account::ClientNetworkAccount<
        citadel_crypt::ratchets::stacked::StackedRatchet,
        citadel_crypt::ratchets::stacked::StackedRatchet,
    >;
    const BEFORE_THE_KEY: &[u8] = include_bytes!("../tests/fixtures/cnac-before-signing-key.bin");

    fn drawn_for(bytes: &[u8]) -> KeyDrawn {
        use crate::serialization::SyncIO;
        let record = Record::deserialize_from_vector(bytes).expect("the record loads");
        record
            .p2p_signing_key_or_draw()
            .expect("a client's own record")
            .1
    }

    /// Control: treat every decode error as the end of the record in `is_end_of_record` → the
    /// malformed key is drawn as `ForLegacyRecord` and this test fails.
    #[test]
    fn a_missing_key_is_quiet_and_a_malformed_one_is_reported() {
        assert_eq!(drawn_for(BEFORE_THE_KEY), KeyDrawn::ForLegacyRecord);
        let mut malformed = BEFORE_THE_KEY.to_vec();
        malformed.push(2); // an Option tag that is neither None (0) nor Some (1)
        assert!(matches!(
            drawn_for(&malformed),
            KeyDrawn::ReplacedUndecodable(_)
        ));
        let mut held = BEFORE_THE_KEY.to_vec();
        held.push(1);
        held.extend_from_slice(&[5; 32]);
        assert_eq!(drawn_for(&held), KeyDrawn::Held);
    }
}
