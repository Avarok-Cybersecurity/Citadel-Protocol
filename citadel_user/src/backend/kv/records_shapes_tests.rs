//! Every serde shape a field can take: a keyed map gives one record per entry, anything else (a
//! struct without a keyed map too) is one record of its bincode, and the whole reads back and reassembles to the
//! value's own bincode. What cannot be stored is refused by name, writing and reading.
//!
//! Controls: make `Probe::serialize_map` open the map (`Ok(..)` with `Impossible` is not
//! constructible, so return `Signal::Fail`) → `every_shape_is_one_record_and_round_trips` fails;
//! accept `SEGMENT_STR` in `Segment::deserialize_u64` → `a_key_stored_as_the_wrong_type_is_refused`
//! fails.

use super::assemble::assemble;
use super::keyed::{self, KEYED};
use super::keys::RecordKey;
use super::records_de::{from_records, RecordSet};
use super::records_ser::{to_records, Records, SEGMENT_U64};
use serde::ser::{Error as _, SerializeMap};
use serde::{Deserialize, Serialize, Serializer};
use std::collections::{BTreeMap, HashMap};

#[derive(Serialize, Deserialize, PartialEq, Debug, Clone)]
struct Unit;
#[derive(Serialize, Deserialize, PartialEq, Debug, Clone)]
struct Wrap(u16);
#[derive(Serialize, Deserialize, PartialEq, Debug, Clone)]
struct Pair(u8, i8);
#[derive(Serialize, Deserialize, PartialEq, Debug, Clone)]
struct Inner {
    x: u8,
    note: String,
}
#[derive(Serialize, Deserialize, PartialEq, Debug, Clone)]
enum Shape {
    Unit,
    Newtype(u8),
    Tuple(u8, u16),
    Struct { a: u32 },
}

#[derive(Serialize, Deserialize, PartialEq, Debug, Clone)]
struct Shapes {
    b: bool,
    i1: i8,
    i2: i16,
    i4: i32,
    i8: i64,
    u1: u8,
    u2: u16,
    u4: u32,
    u8: u64,
    f4: f32,
    f8: f64,
    c: char,
    s: String,
    none: Option<u8>,
    some: Option<u8>,
    unit: (),
    unit_struct: Unit,
    newtype: Wrap,
    seq: Vec<u16>,
    tuple: (u8, u32),
    tuple_struct: Pair,
    map: BTreeMap<u8, u8>,
    variants: [Shape; 4],
    unit_variant: Shape,
    newtype_variant: Shape,
    tuple_variant: Shape,
    struct_variant: Shape,
    inner: Inner,
    #[serde(default, with = "keyed")]
    by_id: HashMap<u64, Vec<u8>>,
    #[serde(default, with = "keyed")]
    by_name: HashMap<String, HashMap<u64, Vec<u8>>>,
}

const LEAVES: usize = 27;

fn shapes() -> Shapes {
    Shapes {
        b: true,
        i1: -1,
        i2: -2,
        i4: -4,
        i8: -8,
        u1: 1,
        u2: 2,
        u4: 4,
        u8: 8,
        f4: 0.5,
        f8: -0.25,
        c: 'é',
        s: "text".into(),
        none: None,
        some: Some(3),
        unit: (),
        unit_struct: Unit,
        newtype: Wrap(9),
        seq: vec![1, 2, 3],
        tuple: (5, 6),
        tuple_struct: Pair(7, -7),
        map: BTreeMap::from([(1, 2), (3, 4)]),
        variants: [
            Shape::Unit,
            Shape::Newtype(1),
            Shape::Tuple(2, 3),
            Shape::Struct { a: 4 },
        ],
        unit_variant: Shape::Unit,
        newtype_variant: Shape::Newtype(10),
        tuple_variant: Shape::Tuple(11, 12),
        struct_variant: Shape::Struct { a: 13 },
        inner: Inner {
            x: 14,
            note: "in".into(),
        },
        by_id: HashMap::from([(2, vec![2]), (1, vec![])]),
        by_name: HashMap::from([("n".into(), HashMap::from([(5, vec![5, 5])]))]),
    }
}

fn set_of(records: &Records) -> RecordSet {
    let mut set = RecordSet::default();
    for (key, value) in &records.entries {
        set.insert(key.as_bytes().to_vec(), value.clone());
    }
    set
}

#[test]
fn every_shape_is_one_record_and_round_trips() {
    let value = shapes();
    let records = to_records(&value).unwrap();
    assert_eq!(records.entries.len(), LEAVES + 1 + 2 + 1);
    let root = RecordKey::account();
    let set = set_of(&records);
    assert_eq!(
        set.get(&root.child(b"seq")),
        Some(bincode::serialize(&value.seq).unwrap().as_slice())
    );
    assert_eq!(
        set.get(&root.child(b"inner")),
        Some(bincode::serialize(&value.inner).unwrap().as_slice())
    );
    assert!(set
        .get(&root.child(b"by_id").child(&[&[SEGMENT_U64][..], &2u64.to_be_bytes()].concat()))
        .is_some());
    assert_eq!(from_records::<Shapes>(&set).unwrap(), value);
    let mut sorted = value.clone();
    sorted.by_id = HashMap::from([(1, vec![])]);
    let records = to_records(&sorted).unwrap();
    assert_eq!(
        assemble(&records.layout, &set_of(&records)).unwrap(),
        bincode::serialize(&sorted).unwrap()
    );
}

/// `T` as a keyed map would announce itself, so the record serializer insists it is a map.
struct AsKeyed<T>(T);
impl<T: Serialize> Serialize for AsKeyed<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_newtype_struct(KEYED, &self.0)
    }
}

/// A map of one entry whose key is `K`.
struct OneEntry<K>(K);
impl<K: Serialize> Serialize for OneEntry<K> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(1))?;
        map.serialize_entry(&self.0, &vec![1u8])?;
        map.end()
    }
}

#[derive(Serialize)]
struct Holding<T> {
    field: T,
}

fn refusal<T: Serialize>(field: T) -> String {
    to_records(&Holding { field }).unwrap_err()
}

macro_rules! each_refused {
    ($why:expr, $wrap:ident: $($value:expr),* $(,)?) => {
        $(assert_eq!(refusal($wrap($value)), $why, "{}", stringify!($value));)*
    };
}

#[test]
fn a_keyed_field_that_is_not_a_map_is_refused() {
    each_refused!("a keyed field must serialize as a map", AsKeyed:
        true, 1i8, 1i16, 1i32, 1i64, 1u8, 1u16, 1u32, 1u64, 1f32, 1f64, 'c', "s",
        Bytes, None::<u8>, Some(1u8), (), Unit, Shape::Unit, Shape::Newtype(1), vec![1u8],
        (1u8, 2u8), Pair(1, 1), Shape::Tuple(1, 1), Inner { x: 1, note: String::new() },
        Shape::Struct { a: 1 });
    let wrapped = to_records(&Holding {
        field: AsKeyed(Wrap(1)),
    });
    assert!(wrapped.is_err(), "a newtype around a non-map is still no map");
}

#[test]
fn a_key_that_is_not_a_u64_or_a_string_is_refused() {
    each_refused!("a keyed map's key must be a u64 or a string", keyed_entry:
        true, 1i8, 1i16, 1i32, 1i64, 1u8, 1u16, 1u32, 1f32, 1f64, 'c', Bytes, None::<u8>,
        Some(1u8), (), Unit, Shape::Unit, Shape::Newtype(1), Wrap(1), vec![1u8], (1u8, 2u8),
        Pair(1, 1), Shape::Tuple(1, 1), BTreeMap::from([(1u8, 1u8)]),
        Inner { x: 1, note: String::new() }, Shape::Struct { a: 1 });
    let keyed = to_records(&Holding {
        field: AsKeyed(Wrap2(OneEntry(7u64))),
    })
    .unwrap();
    assert_eq!(keyed.entries.len(), 1, "a newtype around a map is the map");
}

#[derive(Serialize)]
struct Wrap2<T>(T);

fn keyed_entry<K: Serialize>(key: K) -> AsKeyed<OneEntry<K>> {
    AsKeyed(OneEntry(key))
}

/// Serializes with `serialize_bytes`, as `serde_bytes` would.
struct Bytes;
impl Serialize for Bytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&[1, 2])
    }
}

/// A value whose serialization fails.
struct Broken;
impl Serialize for Broken {
    fn serialize<S: Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
        Err(S::Error::custom("broken on purpose"))
    }
}

#[test]
fn only_a_struct_is_an_account_and_a_failing_field_fails_it() {
    assert_eq!(
        to_records(&5u64).unwrap_err(),
        "an account must serialize as a struct"
    );
    assert_eq!(refusal(Broken), "broken on purpose");
}
