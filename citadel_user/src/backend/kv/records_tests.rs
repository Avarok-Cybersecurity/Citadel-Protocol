//! Accounts as records: the mapping is the serde names, it round-trips, and a keyed map leaves
//! the whole-account bincode exactly as it was.
//!
//! Controls: make `StructProbe::end` always explode → `nested_structs_without_a_keyed_map_are_one_record`
//! fails; drop the `KEYED` match in `Probe::serialize_newtype_struct` → the byte map becomes one
//! record and `each_byte_map_entry_is_a_record` fails.

use super::assemble::assemble;
use super::keyed;
use super::keys::RecordKey;
use super::records_de::{from_records, RecordSet};
use super::records_ser::{segment, to_records, Records};
use super::verify::{equivalent, stored_exactly};
use crate::serialization::SyncIO;
use citadel_crypt::ratchets::stacked::StackedRatchet;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

type Account = crate::client_account::ClientNetworkAccount<StackedRatchet, StackedRatchet>;
type ByteMap = HashMap<u64, HashMap<String, HashMap<String, Vec<u8>>>>;
const FIXTURE: &[u8] = include_bytes!("../../../tests/fixtures/cnac-before-signing-key.bin");

fn account_with_values() -> Account {
    let account = Account::deserialize_from_vector(FIXTURE).expect("the fixture loads");
    {
        let mut state = account.write();
        for (peer, key, sub, value) in [
            (0u64, "k", "a", vec![1u8]),
            (0, "k", "b\0x", vec![]),
            (7, "other", "z", vec![9; 40]),
        ] {
            let _ = state
                .byte_map
                .entry(peer)
                .or_default()
                .entry(key.into())
                .or_default()
                .insert(sub.into(), value);
        }
    }
    account
}

fn set_of(records: &Records) -> RecordSet {
    let mut set = RecordSet::default();
    for (key, value) in &records.entries {
        set.insert(key.as_bytes().to_vec(), value.clone());
    }
    set
}

fn byte_map(account: &Account) -> ByteMap {
    account.read().byte_map.clone()
}

#[test]
fn each_byte_map_entry_is_a_record() {
    let records = to_records(&account_with_values()).unwrap();
    let root = RecordKey::account()
        .child(b"inner")
        .child(b"peer_state")
        .child(b"byte_map");
    let under: Vec<_> = records
        .entries
        .iter()
        .filter(|(key, _)| key.as_bytes().starts_with(root.as_bytes()))
        .collect();
    assert_eq!(under.len(), 3, "one record per entry");
    let named = root
        .child(&segment(&7u64).unwrap())
        .child(&segment("other").unwrap())
        .child(&segment("z").unwrap());
    let (_, value) = records
        .entries
        .iter()
        .find(|(key, _)| *key == named)
        .expect("named by peer, key, sub-key");
    assert_eq!(value, &bincode::serialize(&vec![9u8; 40]).unwrap());
    assert!(records.keyed.contains(&root));
}

#[test]
fn nested_structs_without_a_keyed_map_are_one_record() {
    let records = to_records(&account_with_values()).unwrap();
    let names: Vec<_> = records.entries.iter().map(|(key, _)| key.clone()).collect();
    let field = |name: &str| RecordKey::account().child(b"inner").child(name.as_bytes());
    for leaf in ["cid", "adjacent_nac", "auth_store", "crypto_session_state"] {
        assert!(names.contains(&field(leaf)), "{leaf} is one record");
    }
    assert!(
        names.contains(&field("peer_state").child(b"mutuals")),
        "the struct with the map is opened"
    );
}

#[test]
fn an_account_round_trips_through_its_records() {
    let account = account_with_values();
    let records = to_records(&account).unwrap();
    let rebuilt: Account = from_records(&set_of(&records)).unwrap();
    assert_eq!(byte_map(&rebuilt), byte_map(&account));
    assert_eq!(rebuilt.get_cid(), account.get_cid());
    let again = to_records(&rebuilt).unwrap();
    let control = to_records(
        &Account::deserialize_from_vector(&account.generate_proper_bytes().unwrap()).unwrap(),
    )
    .unwrap();
    equivalent(&records, &again, &control).expect("the rebuilt account gives the same records");
    stored_exactly(&records, &set_of(&records)).unwrap();
}

#[test]
fn an_empty_byte_map_has_no_records_and_reads_back_empty() {
    let account = Account::deserialize_from_vector(FIXTURE).unwrap();
    account.write().byte_map.clear();
    let records = to_records(&account).unwrap();
    let rebuilt: Account = from_records(&set_of(&records)).unwrap();
    assert!(byte_map(&rebuilt).is_empty());
}

#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct Plain {
    before: u8,
    map: ByteMap,
    after: u8,
}

#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct Keyed {
    before: u8,
    #[serde(default, with = "keyed")]
    map: ByteMap,
    after: u8,
}

#[test]
fn a_keyed_map_is_bincode_transparent() {
    let mut map = ByteMap::new();
    let _ = map
        .entry(3)
        .or_default()
        .entry("k".into())
        .or_default()
        .insert("s".into(), vec![1, 2]);
    let plain = Plain {
        before: 1,
        map: map.clone(),
        after: 2,
    };
    let keyed = Keyed {
        before: 1,
        map,
        after: 2,
    };
    let (a, b) = (
        bincode::serialize(&plain).unwrap(),
        bincode::serialize(&keyed).unwrap(),
    );
    assert_eq!(a, b);
    let options = citadel_io::decode::bounded_options(a.len());
    assert_eq!(
        bincode::Options::deserialize::<Keyed>(options, &a).unwrap(),
        keyed
    );
    let account = account_with_values();
    let reread =
        Account::deserialize_from_vector(&account.generate_proper_bytes().unwrap()).unwrap();
    assert_eq!(byte_map(&reread), byte_map(&account));
}

#[test]
fn stored_records_assemble_into_the_whole_account_bytes() {
    // One entry per map level, so hash-map order cannot reorder anything.
    let account = Account::deserialize_from_vector(FIXTURE).unwrap();
    let _ = account
        .write()
        .byte_map
        .entry(5)
        .or_default()
        .entry("k".into())
        .or_default()
        .insert("s".into(), vec![4, 2]);
    let records = to_records(&account).unwrap();
    let bytes = assemble(&records.layout, &set_of(&records)).unwrap();
    assert_eq!(bytes, account.generate_proper_bytes().unwrap());
    let many = account_with_values();
    let records = to_records(&many).unwrap();
    let rebuilt =
        Account::deserialize_from_vector(&assemble(&records.layout, &set_of(&records)).unwrap())
            .unwrap();
    assert_eq!(byte_map(&rebuilt), byte_map(&many));
}
