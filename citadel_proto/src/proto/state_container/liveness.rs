//! Server side: whether a client is still there, under the server's
//! [`KeepAlivePolicy`](crate::proto::keep_alive_policy::KeepAlivePolicy). A keep-alive or a probe
//! reply from the client counts as hearing from it.

use super::includes::*;
use crate::proto::keep_alive_policy::{KeepAlivePolicy, Liveness};
use crate::proto::server_probe::PROBE;

impl<R: Ratchet> StateContainerInner<R> {
    /// Run every policy interval: `false` when the client has been silent past the timeout and
    /// no packet from it has been confirmed within the timeout either, so the session ends; a
    /// client silent past the interval is probed.
    pub(crate) fn check_client_liveness(
        &mut self,
        policy: KeepAlivePolicy,
        to_primary_stream: &OutboundPrimaryStreamSender,
        now_ns: i64,
    ) -> bool {
        let last_heard = self
            .network_stats
            .last_keep_alive
            .unwrap_or(self.network_stats.measured_since_ns);
        match policy.liveness(now_ns.saturating_sub(last_heard)) {
            Liveness::Heard => true,
            Liveness::Probe => {
                self.send_liveness_probe(to_primary_stream, now_ns);
                true
            }
            Liveness::Gone => !self
                .meta_expiry_state
                .quiet_for_longer_than(policy.timeout()),
        }
    }

    /// The client answered a probe: it is there.
    pub(crate) fn on_client_probe_reply(&mut self, now_ns: i64) {
        let _ = self.network_stats.last_keep_alive.replace(now_ns);
    }

    fn send_liveness_probe(&self, to_primary_stream: &OutboundPrimaryStreamSender, now_ns: i64) {
        let Some(security_level) = self
            .session_security_settings
            .as_ref()
            .map(|settings| settings.security_level)
        else {
            log::warn!(target: "citadel", "No session security level to probe the client with");
            return;
        };
        let Some(ratchet) = self
            .get_virtual_connection_crypto(C2S_IDENTITY_CID)
            .and_then(|crypto| crypto.get_ratchet(None))
        else {
            log::warn!(target: "citadel", "No C2S ratchet to seal the liveness probe with");
            return;
        };
        let probe = packet_crafter::keep_alive::craft_keep_alive_packet_with(
            &ratchet,
            now_ns,
            security_level,
            PROBE,
            0,
        );
        if let Err(err) = to_primary_stream.unbounded_send(probe) {
            log::warn!(target: "citadel", "Unable to send the liveness probe: {err}");
        }
    }
}
