//! A map stored one record per entry: `#[serde(default, with = "…keyed")]` on the field.
//!
//! To the record serializer the map announces itself as a newtype struct named [`KEYED`]; to every
//! other format (bincode, the legacy whole-account files) a newtype is transparent, so those bytes
//! are exactly a plain map's.

use serde::de::{DeserializeOwned, DeserializeSeed, MapAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::HashMap;
use std::fmt;
use std::hash::Hash;
use std::marker::PhantomData;

/// The name a keyed map gives itself.
pub(crate) const KEYED: &str = "$citadel_user::Keyed";

/// A value of a keyed map: another keyed map, or a leaf.
pub(crate) trait Entry: Sized {
    fn put<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error>;
    fn take<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error>;
}

impl Entry for Vec<u8> {
    fn put<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.serialize(serializer)
    }
    fn take<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Vec::<u8>::deserialize(deserializer)
    }
}

struct Put<'a, V>(&'a V);

impl<V: Entry> Serialize for Put<'_, V> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.put(serializer)
    }
}

struct Entries<'a, K, V>(&'a HashMap<K, V>);

impl<K: Serialize, V: Entry> Serialize for Entries<'_, K, V> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (key, value) in self.0 {
            map.serialize_entry(key, &Put(value))?;
        }
        map.end()
    }
}

struct Take<V>(PhantomData<V>);

impl<'de, V: Entry> DeserializeSeed<'de> for Take<V> {
    type Value = V;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<V, D::Error> {
        V::take(deserializer)
    }
}

struct MapVisitor<K, V>(PhantomData<(K, V)>);

impl<'de, K: DeserializeOwned + Eq + Hash, V: Entry> Visitor<'de> for MapVisitor<K, V> {
    type Value = HashMap<K, V>;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a keyed map")
    }

    fn visit_newtype_struct<D: Deserializer<'de>>(self, inner: D) -> Result<Self::Value, D::Error> {
        inner.deserialize_map(self)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
        let mut out = HashMap::with_capacity(access.size_hint().unwrap_or(0).min(4096));
        while let Some(key) = access.next_key::<K>()? {
            let value = access.next_value_seed(Take::<V>(PhantomData))?;
            let _replaced = out.insert(key, value);
        }
        Ok(out)
    }
}

impl<K: Serialize + DeserializeOwned + Eq + Hash, V: Entry> Entry for HashMap<K, V> {
    fn put<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_newtype_struct(KEYED, &Entries(self))
    }
    fn take<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_newtype_struct(KEYED, MapVisitor(PhantomData))
    }
}

pub(crate) fn serialize<T: Entry, S: Serializer>(
    value: &T,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    value.put(serializer)
}

pub(crate) fn deserialize<'de, T: Entry, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<T, D::Error> {
    T::take(deserializer)
}
