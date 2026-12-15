//! A value rebuilt from its records: the inverse of `records_ser`. A field with a record of its
//! own is read from that record's bincode; a field with records under it is a struct or a keyed
//! map opened up; a field with neither is absent, and its serde default (if it has one) applies.

use super::keyed::KEYED;
use super::keys::RecordKey;
use serde::de::{self, DeserializeOwned, DeserializeSeed, IntoDeserializer, MapAccess, Visitor};
use serde::forward_to_deserialize_any;
use std::collections::BTreeMap;
use std::fmt;

/// Records by key, in key order.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct RecordSet(BTreeMap<Vec<u8>, Vec<u8>>);

impl RecordSet {
    pub(crate) fn insert(&mut self, key: Vec<u8>, value: Vec<u8>) {
        let _replaced = self.0.insert(key, value);
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (&Vec<u8>, &Vec<u8>)> {
        self.0.iter()
    }

    pub(crate) fn get(&self, path: &RecordKey) -> Option<&[u8]> {
        self.0.get(path.as_bytes()).map(Vec::as_slice)
    }

    fn under<'a>(&'a self, path: &'a RecordKey) -> impl Iterator<Item = &'a Vec<u8>> + 'a {
        let start = path.as_bytes().to_vec();
        self.0
            .range(start..)
            .map(|(key, _)| key)
            .take_while(move |key| key.starts_with(path.as_bytes()))
            .filter(move |key| key.len() > path.as_bytes().len())
    }

    /// The segments directly under `path`, each with its own path.
    pub(crate) fn children(&self, path: &RecordKey) -> Vec<(Vec<u8>, RecordKey)> {
        let mut out: Vec<(Vec<u8>, RecordKey)> = Vec::new();
        for key in self.under(path) {
            if let Some((segment, child)) = path.next_segment(key) {
                if out.last().map(|(_, last)| last) != Some(&child) {
                    out.push((segment, child));
                }
            }
        }
        out
    }
}

/// `T` rebuilt from `set`.
pub(crate) fn from_records<T: DeserializeOwned>(set: &RecordSet) -> Result<T, String> {
    T::deserialize(At {
        set,
        path: RecordKey::account(),
    })
    .map_err(|err| err.0)
}

#[derive(Debug)]
pub(crate) struct DeError(String);

impl fmt::Display for DeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for DeError {}

impl de::Error for DeError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        DeError(msg.to_string())
    }
}

/// The value at `path`: its record's bincode, or what is under it.
fn value<'de, S: DeserializeSeed<'de>>(
    set: &'de RecordSet,
    path: RecordKey,
    seed: S,
) -> Result<S::Value, DeError> {
    match set.get(&path) {
        Some(bytes) => {
            let options = citadel_io::decode::bounded_options(bytes.len());
            let mut decoder = bincode::Deserializer::from_slice(bytes, options);
            seed.deserialize(&mut decoder)
                .map_err(|err| DeError(err.to_string()))
        }
        None => seed.deserialize(At { set, path }),
    }
}

struct At<'de> {
    set: &'de RecordSet,
    path: RecordKey,
}

impl<'de> de::Deserializer<'de> for At<'de> {
    type Error = DeError;

    fn deserialize_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value, DeError> {
        Err(DeError(
            "records hold structs and keyed maps here, not single values".into(),
        ))
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, DeError> {
        let present = fields
            .iter()
            .copied()
            .filter(|field| {
                let path = self.path.child(field.as_bytes());
                self.set.get(&path).is_some() || self.set.under(&path).next().is_some()
            })
            .collect();
        visitor.visit_map(Fields {
            set: self.set,
            path: self.path,
            present,
            at: 0,
        })
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, DeError> {
        match name == KEYED {
            true => visitor.visit_newtype_struct(self),
            false => Err(DeError(format!("{name} is not stored as records"))),
        }
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeError> {
        let children = self.set.children(&self.path);
        visitor.visit_map(Entries {
            set: self.set,
            children,
            at: 0,
        })
    }

    forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf
        option unit unit_struct seq tuple tuple_struct enum identifier ignored_any
    }
}

struct Fields<'de> {
    set: &'de RecordSet,
    path: RecordKey,
    present: Vec<&'static str>,
    at: usize,
}

impl<'de> MapAccess<'de> for Fields<'de> {
    type Error = DeError;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, DeError> {
        match self.present.get(self.at) {
            Some(field) => seed.deserialize(field.into_deserializer()).map(Some),
            None => Ok(None),
        }
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, DeError> {
        let field = self.present[self.at];
        self.at += 1;
        value(self.set, self.path.child(field.as_bytes()), seed)
    }
}

struct Entries<'de> {
    set: &'de RecordSet,
    children: Vec<(Vec<u8>, RecordKey)>,
    at: usize,
}

impl<'de> MapAccess<'de> for Entries<'de> {
    type Error = DeError;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, DeError> {
        match self.children.get(self.at) {
            Some((segment, _)) => seed.deserialize(Segment(segment)).map(Some),
            None => Ok(None),
        }
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, DeError> {
        let path = self.children[self.at].1.clone();
        self.at += 1;
        value(self.set, path, seed)
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.children.len() - self.at)
    }
}

#[path = "records_de_segment.rs"]
mod segment;
use segment::Segment;
