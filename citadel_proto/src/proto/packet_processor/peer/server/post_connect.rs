//! Post-Connection Handler for Server-Side Peer Operations
//!
//! This module handles the post-connection phase of peer-to-peer communication on
//! the server side. It manages virtual connection establishment, security settings,
//! and UDP channel setup between connected peers.
//!
//! # Features
//!
//! - Virtual connection establishment
//! - Security level configuration
//! - UDP channel management
//! - Peer signal routing
//! - Session state synchronization
//! - Connection table management
//!
//! # Important Notes
//!
//! - Server-side operations only
//! - Requires established peer sessions
//! - Handles both TCP and UDP channels
//! - Manages bidirectional connections
//! - TODO: Implement disconnect cleanup
//!
//! # Related Components
//!
//! - `CitadelSession`: Session management
//! - `StateContainer`: Connection state
//! - `PeerSignal`: Signal processing
//! - `VirtualConnectionType`: Connection types
//! - `SecurityLevel`: Security settings

use crate::constants::MULTI_DEVICE_SESSIONS_SINCE;
use crate::error::NetworkError;
use crate::prelude::{PeerConnectionType, PeerResponse, PeerSignal};
use crate::proto::misc::platform_ops::PlatformOps;
use crate::proto::packet_processor::includes::VirtualConnectionType;
use crate::proto::packet_processor::peer::peer_cmd_packet::route_signal_response;
use crate::proto::packet_processor::PrimaryProcessorResult;
use crate::proto::peer::peer_layer::Answer;
use crate::proto::remote::Ticket;
use crate::proto::session::CitadelSession;
use crate::proto::session_map::DeviceTarget;
use crate::proto::state_container::relay_route::ForgedRoute;
use citadel_crypt::ratchets::Ratchet;
use citadel_types::crypto::SecurityLevel;
use citadel_types::proto::{SessionSecuritySettings, UdpMode};

#[cfg_attr(feature = "localhost-testing", tracing::instrument(
    level = "trace",
    target = "citadel",
    skip_all,
    ret,
    err,
    fields(is_server = session.is_server, session_cid = session_cid, target_cid = target_cid)
))]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_response_phase_post_connect<R: Ratchet, T: PlatformOps>(
    peer_conn_type: PeerConnectionType,
    ticket: Ticket,
    peer_response: PeerResponse,
    endpoint_security_level: SessionSecuritySettings,
    udp_enabled: UdpMode,
    session_cid: u64,
    target_cid: u64,
    timestamp: i64,
    session: &CitadelSession<R, T>,
    sess_ratchet: &R,
    security_level: SecurityLevel,
) -> Result<PrimaryProcessorResult, NetworkError> {
    let accepted = forges_routes(&peer_response);
    // the signal is going to be routed from HyperLAN Client B to HyperLAN client A (response phase)
    route_signal_response(PeerSignal::PostConnect {
        peer_conn_type,
        ticket_opt: Some(ticket),
        invitee_response: Some(peer_response),
        session_security_settings: endpoint_security_level,
        udp_mode: udp_enabled,
        session_password: None,
    }, session_cid, target_cid, timestamp, ticket, if accepted { Answer::Accepts } else { Answer::Refuses }, session.clone(), sess_ratchet,
                          |this_sess, peer_sess, _original_tracked_posting| {
                              // when the route finishes, we need to update both sessions to allow high-level message-passing
                              // In other words, forge a virtual connection
                              // In order for routing of packets to be fast, we need to get the direct handles of the stream
                              // placed into the state_containers
                              if !accepted {
                                  log::trace!(target: "citadel", "{session_cid} did not accept {target_cid}'s connect request; no route forged");
                                  return;
                              }
                              if let Some(this_tcp_sender) = this_sess.to_primary_stream.clone() {
                                  if let Some(peer_tcp_sender) = peer_sess.to_primary_stream.clone() {
                                      let mut this_sess_state_container = inner_mut_state!(this_sess.state_container);
                                      let mut peer_sess_state_container = inner_mut_state!(peer_sess.state_container);

                                      // The UDP senders may not exist (e.g., TCP only mode)
                                      let this_udp_sender = this_sess_state_container.udp_primary_outbound_tx.clone();
                                      let peer_udp_sender = peer_sess_state_container.udp_primary_outbound_tx.clone();
                                      // rel to this local sess, the key = target_cid, then (session_cid, target_cid)
                                      let virtual_conn_relative_to_this = VirtualConnectionType::LocalGroupPeer {
                                          session_cid,
                                          peer_cid: target_cid,
                                      };
                                      let virtual_conn_relative_to_peer = VirtualConnectionType::LocalGroupPeer {
                                          session_cid: target_cid,
                                          peer_cid: session_cid,
                                      };
                                      // Each vConn records the incarnation of the session it points AT,
                                      // so a lingering session's teardown can tell its own vConn from a
                                      // replacement's. See VirtualConnection::peer_session_init_time.
                                      // Each vConn also records the device it points at: the route binds
                                      // the accepting device and the requesting one, among however many
                                      // of either account are signed in.
                                      let (Some(this_key), Some(peer_key)) = (this_sess.session_key(), peer_sess.session_key()) else {
                                          log::error!(target: "citadel", "Not forging {session_cid} <-> {target_cid}: a session of the pair was never admitted");
                                          return;
                                      };
                                      let forged = ForgedRoute::forged(ticket, this_sess_state_container.active_virtual_connections.get(&target_cid));
                                      let record = if forged.by() == ticket { "fresh".to_string() } else { format!("kept from the accept on {}", forged.by()) };
                                      log::info!(target: "citadel", "Routes {this_key:?} <-> {peer_key:?} forged by the accept on {ticket}; record {record}");
                                      this_sess_state_container.insert_new_virtual_connection_as_server(target_cid, virtual_conn_relative_to_this, peer_udp_sender, peer_tcp_sender, (peer_sess.init_time, peer_key.device), forged.clone());
                                      peer_sess_state_container.insert_new_virtual_connection_as_server(session_cid, virtual_conn_relative_to_peer, this_udp_sender, this_tcp_sender, (this_sess.init_time, this_key.device), forged);
                                      // The request rang every device of this account; it is answered here. A
                                      // node older than the multi-device release is not told: it is the account's
                                      // first device and its ring ends as it did before (by the requester's timeout).
                                      let answered_elsewhere = PeerSignal::PostConnect {
                                          peer_conn_type: peer_conn_type.reverse(),
                                          ticket_opt: Some(ticket),
                                          invitee_response: Some(PeerResponse::Err(Some(ANSWERED_ON_ANOTHER_DEVICE.to_string()))),
                                          session_security_settings: endpoint_security_level,
                                          udp_mode: udp_enabled,
                                          session_password: None,
                                      };
                                      let _ = this_sess.session_manager.send_signal_to_sessions_since(DeviceTarget::OthersOf(this_key), Some(MULTI_DEVICE_SESSIONS_SINCE), ticket, answered_elsewhere, timestamp, security_level);
                                      // TODO: Ensure that, upon disconnect, the corresponding entry gets dropped in the connection table of not the dropped peer
                                  }
                              }
                          }, security_level).await
}

/// What the other devices of an account that a connect request rang are told, once one device
/// accepted it.
pub const ANSWERED_ON_ANOTHER_DEVICE: &str = "Answered on another device";

/// Whether a response to a connect request makes the server forge the pair's relay routes: only
/// an acceptance does. A declined or failed request leaves the pair with no route.
fn forges_routes(response: &PeerResponse) -> bool {
    matches!(response, PeerResponse::Accept(_))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_accepted_request_forges_the_pairs_routes() {
        assert!(forges_routes(&PeerResponse::Accept(None)));
        for refused in [
            PeerResponse::Decline,
            PeerResponse::Err(None),
            PeerResponse::Timeout,
            PeerResponse::None,
            PeerResponse::Disconnected(String::new()),
        ] {
            assert!(!forges_routes(&refused), "{refused:?} forged a route");
        }
    }
}
