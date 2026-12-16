//! # Citadel Protocol Core Implementation
//!
//! This module implements the core networking and protocol functionality of the Citadel Protocol.
//! It provides a comprehensive set of components for secure communication, session management,
//! and packet processing.
//!
//! ## Features
//! - **Session Management**: Handles connection lifecycles and state
//! - **Packet Processing**: Efficient packet encoding, validation, and routing
//! - **Security**: Implements encryption, key rotation, and validation
//! - **Peer Communication**: Manages peer-to-peer and group channels
//! - **State Management**: Tracks connection and operation states
//!
//! ## Module Structure
//! - `node`: Core HyperNode implementation
//! - `packet`: Fundamental packet types and processing
//! - `peer`: Peer-to-peer communication layer
//! - `session`: Connection session management
//! - `validation`: Packet validation and security
//!
//! ## Important Notes
//! - All packet processing is inlined for performance
//! - Session management is CID-based
//! - State containers handle different protocol stages
//! - Transfer stats track performance metrics
//!
//! ## Related Components
//! - `citadel_crypt`: Provides cryptographic primitives
//! - `citadel_wire`: Handles low-level networking
//! - `citadel_types`: Common type definitions
//! - `citadel_user`: User management and authentication
//!

use crate::proto::misc::platform_ops::PlatformOps;
use crate::proto::outbound_sender::OutboundPrimaryStreamSender;
use crate::proto::packet::HdpHeader;
use crate::proto::session::CitadelSession;
use crate::proto::state_container::StateContainerInner;
use citadel_crypt::ratchets::Ratchet;

pub(crate) mod client_resume_store;
pub(crate) mod connect_credentials;
#[cfg(test)]
mod crafter_sizing_tests;
/// Tracks disconnect signals to ensure at most 1 per session/peer
pub(crate) mod disconnect_tracker;
pub(crate) mod endpoint_crypto_accessor;
pub(crate) mod group_lane;
/// How a server learns that a client has gone (required server configuration).
pub mod keep_alive_policy;
/// The RobustConnectionManager's protocol side
pub mod link;
pub(crate) mod misc;
/// Used at each HyperNode
pub mod node;
pub mod node_request;
mod node_request_device;
pub mod node_result;
/// A cloneable handle for sending data through UDP ports
pub(crate) mod outbound_budget;
mod outbound_budget_tests;
pub(crate) mod outbound_primary;
mod outbound_primary_tests;
pub(crate) mod outbound_sender;
pub(crate) mod outbound_total;
pub(crate) mod outbound_udp_sender;
/// The fundamental packet types
pub(crate) mod packet;
/// For creating specific packet types
pub(crate) mod packet_crafter;
/// Contains the library for processing inbound packet types. all #[inline]'d
pub(crate) mod packet_processor;
pub(crate) mod path_policy;
pub(crate) mod peer;
pub(crate) mod pq_sign_in;
/// Manages multiple sessions
pub(crate) mod provisional_reservation;
pub mod remote;
mod reseal_tests;
pub(crate) mod seal_identity;
#[cfg(test)]
mod seal_order_hook;
#[cfg(test)]
mod seal_order_tests;
pub(crate) mod sealable;
pub(crate) mod send_credit;
mod send_credit_tests;
/// Each CID gets a session
pub mod server_limits;
pub mod server_probe;
pub(crate) mod session;
mod session_abandon;
pub(crate) mod session_end_devices;
pub(crate) mod session_ledger;
pub(crate) mod session_manager;
pub(crate) mod session_map;
mod session_probe;
pub(crate) mod session_queue_handler;
#[cfg(test)]
mod session_queue_handler_tests;
pub(crate) mod session_repath;
pub(crate) mod session_resume;
pub(crate) mod session_resume_store;
mod session_send;
mod session_unsent;
mod session_unsent_tests;
/// For keeping track of the stages of different processes
pub(crate) mod state_container;
/// For organizing the stage containers
pub(crate) mod state_subcontainers;
/// Byte counters by network path and traffic class
pub mod traffic;
/// ~!
pub(crate) mod transfer_stats;
mod udp_packet_tests;
#[cfg(test)]
mod udp_routing_tests;
/// Packet validations. This is not the same as encryption
pub(crate) mod validation;
/// Which adjacent nodes this node takes part with
pub mod version_gate;

/// The primary stream a response about a file goes back on
pub(crate) fn get_file_primary_stream<R: Ratchet, T: PlatformOps>(
    header: &HdpHeader,
    session: &CitadelSession<R, T>,
    state_container: &StateContainerInner<R>,
) -> Option<OutboundPrimaryStreamSender> {
    if header.target_cid.get() != 0 {
        state_container
            .get_file_stream(header.session_cid.get())
            .cloned()
    } else {
        session.to_primary_stream.clone()
    }
}

use crate::proto::sealable::Sealable;

pub(crate) fn send_with_error_logging(stream: &OutboundPrimaryStreamSender, packet: Sealable) {
    if let Err(err) = stream.send_sealable(packet) {
        log::error!(target: "citadel", "Error while sending packet outbound: {err:?}")
    }
}
