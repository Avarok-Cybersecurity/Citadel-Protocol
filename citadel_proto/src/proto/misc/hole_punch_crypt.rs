//! The sealing of hole punch traffic under a session's ratchet.

use citadel_crypt::ratchets::Ratchet;
use citadel_types::crypto::SecurityLevel;
use citadel_wire::udp_traversal::linear::encrypted_config_container::HolePunchConfigContainer;

use crate::proto::packet_crafter;

/// Generate a `HolePunchConfigContainer` with encryption/decryption closures.
pub(crate) fn generate_hole_punch_crypt_container<R: Ratchet>(
    ratchet: R,
    security_level: SecurityLevel,
    target_cid: u64,
) -> HolePunchConfigContainer {
    let ratchet_cloned = ratchet.clone();
    HolePunchConfigContainer::new(
        move |plaintext| {
            packet_crafter::hole_punch::generate_packet(
                &ratchet,
                plaintext,
                security_level,
                target_cid,
            )
        },
        move |packet| {
            packet_crafter::hole_punch::decrypt_packet(&ratchet_cloned, packet, security_level)
        },
    )
}
