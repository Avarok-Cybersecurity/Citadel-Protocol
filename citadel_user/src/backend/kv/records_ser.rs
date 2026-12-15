//! A value as records: one per field of a struct, named by its serde name; a field that is itself
//! a struct holding a keyed map is opened up the same way, and a keyed map gives one record per
//! entry. Everything else is one record holding the field's bincode, the codec the whole-account
//! files use, so a field's record is the bytes it has inside such a file.

use super::keyed::KEYED;
use super::keys::RecordKey;
use serde::ser::{Impossible, SerializeStruct};
use serde::{Serialize, Serializer};
use std::fmt;

/// The records of a value, the paths of its keyed maps, and the order its parts serialize in.
#[derive(Debug, Default)]
pub(crate) struct Records {
    pub(crate) entries: Vec<(RecordKey, Vec<u8>)>,
    pub(crate) keyed: Vec<RecordKey>,
    pub(crate) layout: Vec<Part>,
}

/// A part of a value's bincode, in order: one record, or a keyed map (its entries follow it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Part {
    Leaf(RecordKey),
    Map(RecordKey),
}

impl Records {
    fn extend(&mut self, other: Records) {
        self.entries.extend(other.entries);
        self.keyed.extend(other.keyed);
        self.layout.extend(other.layout);
    }
}

/// Why probing stopped: the value is one record, or it cannot be stored.
#[derive(Debug)]
pub(crate) enum Signal {
    Leaf,
    Fail(String),
}

impl fmt::Display for Signal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Signal::Leaf => f.write_str("a single record"),
            Signal::Fail(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for Signal {}

impl serde::ser::Error for Signal {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Signal::Fail(msg.to_string())
    }
}

/// The records of `value`, which must serialize as a struct.
pub(crate) fn to_records<T: Serialize>(value: &T) -> Result<Records, String> {
    let probe = Probe {
        path: RecordKey::account(),
        top: true,
    };
    value.serialize(probe).map_err(|signal| match signal {
        Signal::Leaf => "an account must serialize as a struct".to_string(),
        Signal::Fail(why) => why,
    })
}

/// One record's bytes: what the field is inside a whole-account file.
pub(crate) fn leaf<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, Signal> {
    bincode::serialize(value).map_err(|err| Signal::Fail(err.to_string()))
}

fn field<T: Serialize + ?Sized>(
    out: &mut Records,
    path: RecordKey,
    value: &T,
) -> Result<(), Signal> {
    match value.serialize(Probe {
        path: path.clone(),
        top: false,
    }) {
        Ok(records) => out.extend(records),
        Err(Signal::Leaf) => {
            out.entries.push((path.clone(), leaf(value)?));
            out.layout.push(Part::Leaf(path));
        }
        Err(fail) => return Err(fail),
    }
    Ok(())
}

struct Probe {
    path: RecordKey,
    top: bool,
}

macro_rules! leaves {
    ($($name:ident($($arg:ty),*);)*) => {
        $(fn $name(self, $(_: $arg),*) -> Result<Records, Signal> { Err(Signal::Leaf) })*
    };
}

impl Serializer for Probe {
    type Ok = Records;
    type Error = Signal;
    type SerializeSeq = Impossible<Records, Signal>;
    type SerializeTuple = Impossible<Records, Signal>;
    type SerializeTupleStruct = Impossible<Records, Signal>;
    type SerializeTupleVariant = Impossible<Records, Signal>;
    type SerializeMap = Impossible<Records, Signal>;
    type SerializeStruct = StructProbe;
    type SerializeStructVariant = Impossible<Records, Signal>;

    leaves! {
        serialize_bool(bool); serialize_i8(i8); serialize_i16(i16); serialize_i32(i32);
        serialize_i64(i64); serialize_u8(u8); serialize_u16(u16); serialize_u32(u32);
        serialize_u64(u64); serialize_f32(f32); serialize_f64(f64); serialize_char(char);
        serialize_str(&str); serialize_bytes(&[u8]); serialize_none(); serialize_unit();
        serialize_unit_struct(&'static str);
        serialize_unit_variant(&'static str, u32, &'static str);
    }

    fn serialize_some<T: Serialize + ?Sized>(self, _: &T) -> Result<Records, Signal> {
        Err(Signal::Leaf)
    }
    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        name: &'static str,
        value: &T,
    ) -> Result<Records, Signal> {
        match name == KEYED {
            true => value.serialize(MapProbe { path: self.path }),
            false => Err(Signal::Leaf),
        }
    }
    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: &T,
    ) -> Result<Records, Signal> {
        Err(Signal::Leaf)
    }
    fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, Signal> {
        Err(Signal::Leaf)
    }
    fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, Signal> {
        Err(Signal::Leaf)
    }
    fn serialize_tuple_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleStruct, Signal> {
        Err(Signal::Leaf)
    }
    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleVariant, Signal> {
        Err(Signal::Leaf)
    }
    fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, Signal> {
        Err(Signal::Leaf)
    }
    fn serialize_struct(self, _: &'static str, _: usize) -> Result<StructProbe, Signal> {
        Ok(StructProbe {
            path: self.path,
            top: self.top,
            records: Records::default(),
        })
    }
    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStructVariant, Signal> {
        Err(Signal::Leaf)
    }
}

struct StructProbe {
    path: RecordKey,
    top: bool,
    records: Records,
}

impl SerializeStruct for StructProbe {
    type Ok = Records;
    type Error = Signal;

    fn serialize_field<T: Serialize + ?Sized>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Signal> {
        field(&mut self.records, self.path.child(key.as_bytes()), value)
    }

    /// A struct with no keyed map inside is one record, unless it is the account itself.
    fn end(self) -> Result<Records, Signal> {
        match self.top || !self.records.keyed.is_empty() {
            true => Ok(self.records),
            false => Err(Signal::Leaf),
        }
    }
}

#[path = "records_ser_map.rs"]
mod map;
use map::MapProbe;
pub(crate) use map::{segment, SEGMENT_STR, SEGMENT_U64};
