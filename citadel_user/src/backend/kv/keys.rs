//! Record keys: a namespace byte, then path segments in an order-preserving, prefix-free encoding,
//! so the keys under a path are exactly the keys that start with that path's bytes.
//!
//! A segment is its bytes with `0x00` escaped as `0x00 0xFF`, closed by `0x00 0x01`.

/// The account's own records: one per serde field, or per entry of a keyed map.
const NS_ACCOUNT: u8 = 1;
/// The store's bookkeeping, outside the account (the migration's marker).
const NS_META: u8 = 0;

const ESCAPE: u8 = 0x00;
const ESCAPED_ZERO: u8 = 0xFF;
const CLOSE: u8 = 0x01;

/// A path of segments under a namespace.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct RecordKey(Vec<u8>);

impl RecordKey {
    /// Where an account's records start.
    pub(crate) fn account() -> Self {
        Self(vec![NS_ACCOUNT])
    }

    /// The bookkeeping record `name`.
    pub(crate) fn meta(name: &str) -> Self {
        Self(vec![NS_META]).child(name.as_bytes())
    }

    /// This path with `segment` after it.
    pub(crate) fn child(&self, segment: &[u8]) -> Self {
        let mut out = Vec::with_capacity(self.0.len() + segment.len() + 2);
        out.extend_from_slice(&self.0);
        for byte in segment {
            match *byte {
                ESCAPE => out.extend_from_slice(&[ESCAPE, ESCAPED_ZERO]),
                other => out.push(other),
            }
        }
        out.extend_from_slice(&[ESCAPE, CLOSE]);
        Self(out)
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    /// Whether `key` is an account record (not bookkeeping).
    pub(crate) fn is_account(key: &[u8]) -> bool {
        key.first() == Some(&NS_ACCOUNT)
    }

    /// The first segment of `key` after this path, decoded, and the path that ends with it. `None`
    /// when `key` is not under this path or ends with it.
    pub(crate) fn next_segment(&self, key: &[u8]) -> Option<(Vec<u8>, RecordKey)> {
        let rest = key.strip_prefix(self.0.as_slice())?;
        let mut decoded = Vec::new();
        let mut at = 0;
        while at + 1 < rest.len() {
            match (rest[at], rest[at + 1]) {
                (ESCAPE, CLOSE) => {
                    let end = self.0.len() + at + 2;
                    return Some((decoded, RecordKey(key[..end].to_vec())));
                }
                (ESCAPE, ESCAPED_ZERO) => {
                    decoded.push(0);
                    at += 2;
                }
                (ESCAPE, _) => return None,
                (byte, _) => {
                    decoded.push(byte);
                    at += 1;
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::RecordKey;

    #[test]
    fn segments_are_prefix_free_and_round_trip() {
        let root = RecordKey::account();
        let ab = root.child(b"ab");
        let a = root.child(b"a");
        assert!(
            !ab.as_bytes().starts_with(a.as_bytes()),
            "\"a\" must not prefix \"ab\""
        );
        for segment in [&b""[..], b"\0", b"a\0b", b"\0\x01\xff", b"plain"] {
            let key = root.child(segment).child(b"tail");
            let (decoded, path) = root.next_segment(key.as_bytes()).expect("a segment");
            assert_eq!(decoded, segment);
            assert_eq!(path, root.child(segment));
        }
        assert!(!RecordKey::is_account(RecordKey::meta("x").as_bytes()));
    }
}
