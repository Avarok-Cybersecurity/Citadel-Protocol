//! A keyed map's entries as records, under segments made from their keys.

use super::{field, Part, Records, Signal};
use crate::backend::kv::keys::RecordKey;
use serde::ser::{Impossible, SerializeMap};
use serde::{Serialize, Serializer};

pub(super) struct MapProbe {
    pub(super) path: RecordKey,
}

fn not_a_map() -> Signal {
    Signal::Fail("a keyed field must serialize as a map".to_string())
}

macro_rules! refuse {
    ($($name:ident($($arg:ty),*) -> $ret:ty;)*) => {
        $(fn $name(self, $(_: $arg),*) -> Result<$ret, Signal> { Err(not_a_map()) })*
    };
}

impl Serializer for MapProbe {
    type Ok = Records;
    type Error = Signal;
    type SerializeSeq = Impossible<Records, Signal>;
    type SerializeTuple = Impossible<Records, Signal>;
    type SerializeTupleStruct = Impossible<Records, Signal>;
    type SerializeTupleVariant = Impossible<Records, Signal>;
    type SerializeMap = MapEntries;
    type SerializeStruct = Impossible<Records, Signal>;
    type SerializeStructVariant = Impossible<Records, Signal>;

    refuse! {
        serialize_bool(bool) -> Records; serialize_i8(i8) -> Records; serialize_i16(i16) -> Records;
        serialize_i32(i32) -> Records; serialize_i64(i64) -> Records; serialize_u8(u8) -> Records;
        serialize_u16(u16) -> Records; serialize_u32(u32) -> Records; serialize_u64(u64) -> Records;
        serialize_f32(f32) -> Records; serialize_f64(f64) -> Records; serialize_char(char) -> Records;
        serialize_str(&str) -> Records; serialize_bytes(&[u8]) -> Records; serialize_none() -> Records;
        serialize_unit() -> Records; serialize_unit_struct(&'static str) -> Records;
        serialize_unit_variant(&'static str, u32, &'static str) -> Records;
        serialize_seq(Option<usize>) -> Self::SerializeSeq; serialize_tuple(usize) -> Self::SerializeTuple;
        serialize_tuple_struct(&'static str, usize) -> Self::SerializeTupleStruct;
        serialize_tuple_variant(&'static str, u32, &'static str, usize) -> Self::SerializeTupleVariant;
        serialize_struct(&'static str, usize) -> Self::SerializeStruct;
        serialize_struct_variant(&'static str, u32, &'static str, usize) -> Self::SerializeStructVariant;
    }

    fn serialize_some<T: Serialize + ?Sized>(self, _: &T) -> Result<Records, Signal> {
        Err(not_a_map())
    }
    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        value: &T,
    ) -> Result<Records, Signal> {
        value.serialize(self)
    }
    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: &T,
    ) -> Result<Records, Signal> {
        Err(not_a_map())
    }
    fn serialize_map(self, _: Option<usize>) -> Result<MapEntries, Signal> {
        let records = Records {
            layout: vec![Part::Map(self.path.clone())],
            ..Records::default()
        };
        Ok(MapEntries {
            path: self.path,
            records,
            key: None,
        })
    }
}

pub(super) struct MapEntries {
    path: RecordKey,
    records: Records,
    key: Option<RecordKey>,
}

impl SerializeMap for MapEntries {
    type Ok = Records;
    type Error = Signal;

    fn serialize_key<T: Serialize + ?Sized>(&mut self, key: &T) -> Result<(), Signal> {
        self.key = Some(self.path.child(&key.serialize(SegmentOf)?));
        Ok(())
    }

    fn serialize_value<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Signal> {
        let path = self
            .key
            .take()
            .ok_or_else(|| Signal::Fail("a value without a key".into()))?;
        field(&mut self.records, path, value)
    }

    fn end(mut self) -> Result<Records, Signal> {
        self.records.keyed.push(self.path);
        Ok(self.records)
    }
}

/// The tag of a segment holding a `u64` key (big-endian, so entries sort by key).
pub(crate) const SEGMENT_U64: u8 = 1;
/// The tag of a segment holding a string key (its UTF-8).
pub(crate) const SEGMENT_STR: u8 = 2;

/// The segment a keyed map's key is stored under: a tag saying its type, then the key.
pub(crate) fn segment<K: Serialize + ?Sized>(key: &K) -> Result<Vec<u8>, String> {
    key.serialize(SegmentOf)
        .map_err(|signal| signal.to_string())
}

struct SegmentOf;

fn unsupported_key() -> Signal {
    Signal::Fail("a keyed map's key must be a u64 or a string".to_string())
}

macro_rules! refuse_key {
    ($($name:ident($($arg:ty),*) -> $ret:ty;)*) => {
        $(fn $name(self, $(_: $arg),*) -> Result<$ret, Signal> { Err(unsupported_key()) })*
    };
}

impl Serializer for SegmentOf {
    type Ok = Vec<u8>;
    type Error = Signal;
    type SerializeSeq = Impossible<Vec<u8>, Signal>;
    type SerializeTuple = Impossible<Vec<u8>, Signal>;
    type SerializeTupleStruct = Impossible<Vec<u8>, Signal>;
    type SerializeTupleVariant = Impossible<Vec<u8>, Signal>;
    type SerializeMap = Impossible<Vec<u8>, Signal>;
    type SerializeStruct = Impossible<Vec<u8>, Signal>;
    type SerializeStructVariant = Impossible<Vec<u8>, Signal>;

    fn serialize_u64(self, v: u64) -> Result<Vec<u8>, Signal> {
        Ok([&[SEGMENT_U64][..], &v.to_be_bytes()].concat())
    }
    fn serialize_str(self, v: &str) -> Result<Vec<u8>, Signal> {
        Ok([&[SEGMENT_STR][..], v.as_bytes()].concat())
    }
    refuse_key! {
        serialize_bool(bool) -> Vec<u8>; serialize_i8(i8) -> Vec<u8>; serialize_i16(i16) -> Vec<u8>;
        serialize_i32(i32) -> Vec<u8>; serialize_i64(i64) -> Vec<u8>; serialize_u8(u8) -> Vec<u8>;
        serialize_u16(u16) -> Vec<u8>; serialize_u32(u32) -> Vec<u8>; serialize_f32(f32) -> Vec<u8>;
        serialize_f64(f64) -> Vec<u8>; serialize_char(char) -> Vec<u8>; serialize_bytes(&[u8]) -> Vec<u8>;
        serialize_none() -> Vec<u8>; serialize_unit() -> Vec<u8>;
        serialize_unit_struct(&'static str) -> Vec<u8>;
        serialize_unit_variant(&'static str, u32, &'static str) -> Vec<u8>;
        serialize_seq(Option<usize>) -> Self::SerializeSeq; serialize_tuple(usize) -> Self::SerializeTuple;
        serialize_tuple_struct(&'static str, usize) -> Self::SerializeTupleStruct;
        serialize_tuple_variant(&'static str, u32, &'static str, usize) -> Self::SerializeTupleVariant;
        serialize_map(Option<usize>) -> Self::SerializeMap;
        serialize_struct(&'static str, usize) -> Self::SerializeStruct;
        serialize_struct_variant(&'static str, u32, &'static str, usize) -> Self::SerializeStructVariant;
    }
    fn serialize_some<T: Serialize + ?Sized>(self, _: &T) -> Result<Vec<u8>, Signal> {
        Err(unsupported_key())
    }
    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        _: &T,
    ) -> Result<Vec<u8>, Signal> {
        Err(unsupported_key())
    }
    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: &T,
    ) -> Result<Vec<u8>, Signal> {
        Err(unsupported_key())
    }
}
