//! What reading records back refuses, and what a migration's checks refuse: each is a way a
//! store could read back wrong, so each must fail rather than give an account.
//!
//! Controls: make `stored_exactly`'s per-record comparison always pass →
//! `a_store_that_reads_back_differently_fails_the_storage_check` fails; drop the unstable-length
//! condition from `equivalent`'s match → `a_rebuilt_account_that_differs_fails_the_mapping_check`
//! fails at its unstable same-length case.

use super::keyed;
use super::keys::RecordKey;
use super::records_de::{from_records, RecordSet};
use super::records_ser::{to_records, Records, SEGMENT_STR, SEGMENT_U64};
use super::verify::{equivalent, stored_exactly};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct ById {
    #[serde(default, with = "keyed")]
    map: HashMap<u64, Vec<u8>>,
}

#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct ByName {
    #[serde(default, with = "keyed")]
    map: HashMap<String, Vec<u8>>,
}

#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct BySigned {
    #[serde(default, with = "keyed")]
    map: HashMap<i32, Vec<u8>>,
}

#[derive(Deserialize, Debug)]
struct Plain {
    #[allow(dead_code)]
    n: u64,
}

#[derive(Deserialize, Debug)]
struct Wrapped {
    #[allow(dead_code)]
    w: Wrap,
}

#[derive(Deserialize, Debug)]
struct Wrap(#[allow(dead_code)] u8);

fn one(path: RecordKey, value: Vec<u8>) -> RecordSet {
    let mut set = RecordSet::default();
    set.insert(path.into_bytes(), value);
    set
}

fn entry(segment: &[u8]) -> RecordSet {
    one(
        RecordKey::account().child(b"map").child(segment),
        bincode::serialize(&vec![1u8]).unwrap(),
    )
}

#[test]
fn a_key_stored_as_the_wrong_type_is_refused() {
    let text = [&[SEGMENT_STR][..], b"k"].concat();
    let number = [&[SEGMENT_U64][..], &7u64.to_be_bytes()].concat();
    assert_eq!(
        from_records::<ById>(&entry(&text)).unwrap_err(),
        "the key is not a u64"
    );
    assert_eq!(
        from_records::<ById>(&entry(&[SEGMENT_U64, 1, 2])).unwrap_err(),
        "a u64 key is 8 bytes"
    );
    assert_eq!(
        from_records::<ByName>(&entry(&number)).unwrap_err(),
        "the key is not a string"
    );
    assert!(from_records::<ByName>(&entry(&[SEGMENT_STR, 0xff])).is_err());
    assert_eq!(
        from_records::<BySigned>(&entry(&number)).unwrap_err(),
        "a keyed map's key must be a u64 or a string"
    );
    assert_eq!(
        from_records::<ById>(&entry(&number)).unwrap().map,
        HashMap::from([(7, vec![1])])
    );
    assert_eq!(
        from_records::<ByName>(&entry(&text)).unwrap().map,
        HashMap::from([("k".to_string(), vec![1])])
    );
}

#[test]
fn records_that_cannot_be_the_type_are_refused() {
    let set = one(RecordKey::account().child(b"n"), vec![1, 2]);
    assert!(
        from_records::<Plain>(&set).is_err(),
        "a u64 record of two bytes"
    );
    assert_eq!(
        from_records::<Plain>(&RecordSet::default()).unwrap_err(),
        "missing field `n`"
    );
    assert_eq!(
        from_records::<u64>(&RecordSet::default()).unwrap_err(),
        "records hold structs and keyed maps here, not single values"
    );
    let under = one(RecordKey::account().child(b"w").child(b"x"), vec![1]);
    assert_eq!(
        from_records::<Wrapped>(&under).unwrap_err(),
        "Wrap is not stored as records"
    );
}

fn records(map: &[(u64, &[u8])]) -> Records {
    to_records(&ById {
        map: map.iter().map(|(k, v)| (*k, v.to_vec())).collect(),
    })
    .unwrap()
}

fn stored(records: &Records) -> RecordSet {
    let mut set = RecordSet::default();
    for (key, value) in &records.entries {
        set.insert(key.as_bytes().to_vec(), value.clone());
    }
    set
}

#[test]
fn a_store_that_reads_back_differently_fails_the_storage_check() {
    let want = records(&[(1, b"ab"), (2, b"c")]);
    stored_exactly(&want, &stored(&want)).unwrap();
    let changed = stored(&records(&[(1, b"ab"), (2, b"d")]));
    assert!(stored_exactly(&want, &changed)
        .unwrap_err()
        .to_string()
        .contains("did not read back as written"));
    let short = stored(&records(&[(1, b"ab")]));
    assert!(stored_exactly(&want, &short)
        .unwrap_err()
        .to_string()
        .contains("2 records written, 1 read back"));
}

#[test]
fn a_rebuilt_account_that_differs_fails_the_mapping_check() {
    let expected = records(&[(1, b"ab"), (2, b"c")]);
    let stable = records(&[(1, b"ab"), (2, b"c")]);
    equivalent(&expected, &records(&[(1, b"ab"), (2, b"c")]), &stable).unwrap();
    equivalent(&expected, &records(&[(1, b"ba"), (2, b"c")]), &stable).unwrap();
    let error = |again: Records, control: &Records| {
        equivalent(&expected, &again, control)
            .unwrap_err()
            .to_string()
    };
    assert!(error(records(&[(1, b"ab")]), &stable).contains("2 records expected"));
    assert!(error(records(&[(1, b"ab"), (3, b"c")]), &stable).contains("has no record"));
    assert!(error(records(&[(1, b"ab"), (2, b"x")]), &stable).contains("differs"));
    let unstable = records(&[(1, b"ab"), (2, b"z")]);
    equivalent(&expected, &records(&[(1, b"ab"), (2, b"x")]), &unstable).unwrap();
    assert!(error(records(&[(1, b"ab"), (2, b"xy")]), &unstable).contains("differs"));
}
