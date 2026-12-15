//! A keyed map's key, read back from the segment it is stored under.

use super::DeError;
use crate::backend::kv::records_ser::{SEGMENT_STR, SEGMENT_U64};
use serde::de::{self, Visitor};
use serde::forward_to_deserialize_any;

/// A keyed map's key, from its segment (see `records_ser_map::segment`).
pub(super) struct Segment<'a>(pub(super) &'a [u8]);

impl<'de> de::Deserializer<'de> for Segment<'_> {
    type Error = DeError;

    fn deserialize_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value, DeError> {
        Err(DeError(
            "a keyed map's key must be a u64 or a string".into(),
        ))
    }

    fn deserialize_u64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeError> {
        let Some((&SEGMENT_U64, key)) = self.0.split_first() else {
            return Err(DeError("the key is not a u64".into()));
        };
        let bytes: [u8; 8] = key
            .try_into()
            .map_err(|_| DeError("a u64 key is 8 bytes".into()))?;
        visitor.visit_u64(u64::from_be_bytes(bytes))
    }

    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeError> {
        let Some((&SEGMENT_STR, key)) = self.0.split_first() else {
            return Err(DeError("the key is not a string".into()));
        };
        let text = std::str::from_utf8(key).map_err(|err| DeError(err.to_string()))?;
        visitor.visit_string(text.to_string())
    }

    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeError> {
        self.deserialize_string(visitor)
    }

    forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u128 f32 f64 char bytes byte_buf option unit
        unit_struct newtype_struct seq tuple tuple_struct map struct enum identifier ignored_any
    }
}
