//! Where the account record keeps its device roster: after the P2P signing key, so a record
//! written before either reads. A record that ends before the roster reads as having one bundle;
//! a roster whose bytes are there but do not decode fails the load, since reading it as one
//! bundle could readmit a device its account revoked.

use super::DeviceRoster;
use crate::account_signing_key_slot::is_end_of_record;
use citadel_crypt::ratchets::Ratchet;
use parking_lot::RwLock;
use serde::de::Error;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub(crate) struct RosterSlot<R: Ratchet>(pub(crate) RwLock<DeviceRoster<R>>);

impl<R: Ratchet> Default for RosterSlot<R> {
    fn default() -> Self {
        Self(RwLock::new(DeviceRoster::default()))
    }
}

impl<R: Ratchet> Serialize for RosterSlot<R> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.read().serialize(serializer)
    }
}

impl<'de, R: Ratchet> Deserialize<'de> for RosterSlot<R> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match DeviceRoster::<R>::deserialize(deserializer) {
            Ok(roster) => Ok(Self(RwLock::new(roster))),
            Err(err) if is_end_of_record(&err.to_string()) => Ok(Self::default()),
            Err(err) => Err(D::Error::custom(format!(
                "the account's device roster does not decode: {err}"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    //! Controls: make every decode error the end of the record in `deserialize` → the garbage
    //! roster loads as one bundle; serialize nothing in `serialize` → the roster does not survive.
    use crate::device_roster::tests::{ratchet, Roster};
    use crate::serialization::SyncIO;
    use citadel_crypt::ratchets::stacked::StackedRatchet;

    type Record = crate::client_account::ClientNetworkAccount<StackedRatchet, StackedRatchet>;
    const BEFORE_THE_KEY: &[u8] =
        include_bytes!("../../tests/fixtures/cnac-before-signing-key.bin");

    fn with_key() -> Vec<u8> {
        let mut bytes = BEFORE_THE_KEY.to_vec();
        bytes.push(0); // no signing key: a server's record of a client
        bytes
    }

    #[test]
    fn records_from_before_the_roster_load_with_one_bundle() {
        for bytes in [BEFORE_THE_KEY.to_vec(), with_key()] {
            let record = Record::deserialize_from_vector(&bytes).expect("the record loads");
            assert!(record.devices().syn_candidates().is_none());
        }
    }

    #[test]
    fn a_roster_survives_and_a_garbled_one_fails_the_load() {
        let mut roster = Roster::default();
        let issuer = (crate::device_cert::FIRST_DEVICE, "first".to_string());
        let request = crate::device_roster::EnrolmentRequest {
            device_id: [2; 16],
            device_key_digest: [3; 32],
            label: "phone".into(),
        };
        let _ = roster.issue(ratchet(), issuer, request, 5).unwrap();
        let mut bytes = with_key();
        bytes.extend(roster.serialize_to_vector().unwrap());
        let record = Record::deserialize_from_vector(&bytes).expect("the record loads");
        assert_eq!(record.devices().list().len(), 1);
        let round = Record::deserialize_from_vector(&record.serialize_to_vector().unwrap());
        assert_eq!(
            round.unwrap().devices().list()[0].device_id,
            crate::device_cert::FIRST_DEVICE
        );

        let mut garbled = with_key();
        garbled.push(7); // an Option tag that is neither None nor Some
        assert!(Record::deserialize_from_vector(&garbled).is_err());
    }
}
