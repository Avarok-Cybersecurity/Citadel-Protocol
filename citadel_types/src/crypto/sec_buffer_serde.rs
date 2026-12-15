//! [`SecBuffer`]'s serde form: exactly a `BytesMut`'s. Decoding copies the bytes straight into the
//! buffer (a kept allocation when they fit one) rather than into an interim heap vector.
use super::SecBuffer;
use serde::de::{Error, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt::Formatter;
use zeroize::Zeroizing;

impl Serialize for SecBuffer {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(self.as_ref())
    }
}

impl<'de> Deserialize<'de> for SecBuffer {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_bytes(SecBufferVisitor)
    }
}

/// Accepts what `BytesMut`'s visitor accepts: bytes, strings and sequences of bytes.
struct SecBufferVisitor;

impl<'de> Visitor<'de> for SecBufferVisitor {
    type Value = SecBuffer;

    fn expecting(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("byte array")
    }

    fn visit_bytes<E: Error>(self, v: &[u8]) -> Result<Self::Value, E> {
        Ok(SecBuffer::from(v))
    }

    fn visit_byte_buf<E: Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
        Ok(SecBuffer::from(v))
    }

    fn visit_str<E: Error>(self, v: &str) -> Result<Self::Value, E> {
        Ok(SecBuffer::from(v))
    }

    fn visit_string<E: Error>(self, v: String) -> Result<Self::Value, E> {
        Ok(SecBuffer::from(v.into_bytes()))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        // The interim vector is wiped when it drops; its bytes are copied into the buffer.
        let mut bytes = Zeroizing::new(Vec::with_capacity(seq.size_hint().unwrap_or(0).min(4096)));
        while let Some(byte) = seq.next_element::<u8>()? {
            bytes.push(byte);
        }
        Ok(SecBuffer::from(&bytes[..]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BytesMut;

    /// The encoding is a `BytesMut`'s, both ways, in a compact and a self-describing format, for
    /// lengths inside and past the kept classes.
    #[test]
    fn the_encoding_is_a_bytes_mut_s() {
        for len in [0usize, 1, 52, 64, 65, 1200, 4096, 4097, 10_000] {
            let raw: Vec<u8> = (0..len).map(|i| (i * 7 + 1) as u8).collect();
            let secret = SecBuffer::from(&raw[..]);
            let plain = BytesMut::from(&raw[..]);

            let encoded = bincode::serialize(&secret).unwrap();
            assert_eq!(encoded, bincode::serialize(&plain).unwrap());
            let back: SecBuffer = citadel_io::decode::deserialize(&encoded).unwrap();
            assert_eq!(back.as_ref(), &raw[..]);
            let from_reader: SecBuffer =
                citadel_io::decode::deserialize_from(&encoded[..], encoded.len()).unwrap();
            assert_eq!(from_reader.as_ref(), &raw[..]);

            let json = serde_json::to_string(&secret).unwrap();
            assert_eq!(json, serde_json::to_string(&plain).unwrap());
            let back: SecBuffer = serde_json::from_str(&json).unwrap();
            assert_eq!(back.as_ref(), &raw[..]);
        }
    }
}
