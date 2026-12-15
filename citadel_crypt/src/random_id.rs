//! Random identifiers (tickets, object ids) without a system call per identifier.
//!
//! `Uuid::new_v4` asks the OS for 16 bytes every time (a `getentropy` system call on macOS,
//! `getrandom` on Linux): 6% of the message path's CPU (proto report #13). [`random_id`] draws the
//! same 16 bytes from the thread's CSPRNG instead: rand's `ThreadRng` (ChaCha12, seeded from the
//! OS and reseeded from it every 64 KiB of output), as the rest of this crate does. The bits are laid
//! out as a version-4 UUID, as before, so an identifier looks exactly like the ones it replaces.

use rand::RngCore;

/// A random version-4 UUID as a `u128` (`Uuid::as_u128` order: big-endian).
pub fn random_id() -> u128 {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    as_uuid_v4(bytes)
}

/// Sets the version (4) and variant (RFC 4122) bits, as `uuid::Builder::from_random_bytes` does.
fn as_uuid_v4(mut bytes: [u8; 16]) -> u128 {
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    u128::from_be_bytes(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn ids_are_version_4_uuids() {
        for _ in 0..1000 {
            let id = random_id();
            assert_eq!((id >> 76) & 0xf, 4, "version nibble");
            assert_eq!((id >> 62) & 0x3, 0b10, "variant bits");
        }
    }

    #[test]
    fn ids_do_not_repeat() {
        let ids: HashSet<u128> = (0..100_000).map(|_| random_id()).collect();
        assert_eq!(ids.len(), 100_000);
    }

    #[test]
    fn the_layout_is_the_uuid_crates() {
        let bytes: [u8; 16] = core::array::from_fn(|i| (i as u8).wrapping_mul(37) ^ 0xa5);
        let theirs = uuid::Builder::from_random_bytes(bytes)
            .into_uuid()
            .as_u128();
        assert_eq!(as_uuid_v4(bytes), theirs);
    }
}
