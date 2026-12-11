//! A node's direct-path policy is required configuration: [`NodeBuilder::build`] refuses any node
//! without one. There is no default policy; production nodes pass
//! [`PRODUCTION_DIRECT_PATH_POLICY`](citadel_proto::prelude::PRODUCTION_DIRECT_PATH_POLICY).
//!
//! The policy lives on the node, not on its TLS config, so it may be set before or after the
//! TLS roots: it reaches every session at build time whatever order the calls came in.

use super::NodeBuilder;
use crate::prelude::{DirectPathPolicy, DirectTransports, PlatformOps, Ratchet};
use citadel_io::{ErrorCode, NetworkError};

impl<R: Ratchet, T: PlatformOps> NodeBuilder<R, T> {
    /// When this node trusts a direct P2P route and when it demotes one to the server relay
    /// (see [`DirectPathPolicy`]). Required for every node type. In a browser it gates and
    /// watches the probed data channel; natively it sets the P2P QUIC keep-alive and idle
    /// timeout.
    pub fn with_direct_path(&mut self, policy: DirectPathPolicy) -> &mut Self {
        self.direct_path = Some(policy);
        self
    }

    /// Narrows what this node opens a direct path to a peer on, from all its platform can
    /// ([`DirectTransports::PLATFORM`]): a native node that names only
    /// [`DirectTransports::WEBRTC`] meets every peer as a browser would. A pair with none in
    /// common stays on the server relay.
    pub fn with_direct_transports(&mut self, transports: DirectTransports) -> &mut Self {
        self.direct_transports = transports.and(DirectTransports::PLATFORM);
        self
    }
}

/// The node's policy, refused when missing, or when this platform cannot hold a path with it.
pub(super) fn required_direct_path(
    policy: Option<DirectPathPolicy>,
) -> Result<DirectPathPolicy, NetworkError> {
    let policy = policy.ok_or_else(|| citadel_io::error!(ErrorCode::NodeDirectPathMissing))?;
    #[cfg(not(target_family = "wasm"))]
    let _ = policy
        .liveness()
        .map_err(|why| citadel_io::error!(ErrorCode::NodeDirectPathInvalid, why))?;
    Ok(policy)
}

#[cfg(all(test, not(target_family = "wasm")))]
mod tests {
    use crate::builder::node_builder::DefaultNodeBuilder;
    use crate::prefabs::server::empty::EmptyKernel;
    use crate::prelude::{DirectPathPolicy, NodeType};
    use crate::test_common::{
        localhost_path_policy, localhost_server_limits, LocalRoots, LOCALHOST_STUN_SERVERS,
    };
    use citadel_io::ErrorCode;
    use std::time::Duration;

    /// Builds a node of `node_type` with everything else it needs, `policy` set before or after
    /// its TLS roots, and returns the error code it was refused with.
    fn build_error(
        node_type: NodeType,
        policy: Option<DirectPathPolicy>,
        policy_first: bool,
    ) -> Option<ErrorCode> {
        let mut builder = DefaultNodeBuilder::default();
        let _ = builder.with_link_manager(crate::prelude::LinkManagerMode::Legacy);
        if let (true, Some(policy)) = (policy_first, policy) {
            let _ = builder.with_direct_path(policy);
        }
        let _ = builder.with_root_source(&LocalRoots).unwrap();
        if let (false, Some(policy)) = (policy_first, policy) {
            let _ = builder.with_direct_path(policy);
        }
        let _ = builder
            .with_node_type(node_type)
            .with_stun_servers(LOCALHOST_STUN_SERVERS)
            .with_max_security_level(crate::test_common::localhost_max_security_level());
        if node_type.is_server() {
            let _ = builder
                .with_path_policy(localhost_path_policy())
                .with_server_limits(localhost_server_limits())
                .with_server_keep_alive(crate::test_common::localhost_keep_alive());
        }
        match builder.build(EmptyKernel::default()) {
            Ok(_) => None,
            Err(err) => Some(
                err.downcast_ref::<citadel_io::NetworkError>()
                    .expect("a typed error")
                    .code(),
            ),
        }
    }

    fn node_types() -> [NodeType; 2] {
        [NodeType::Peer, NodeType::server("127.0.0.1:0").unwrap()]
    }

    #[test]
    fn no_node_is_built_without_a_direct_path_policy() {
        for node_type in node_types() {
            assert_eq!(
                build_error(node_type, None, false),
                Some(ErrorCode::NodeDirectPathMissing),
                "{node_type:?}"
            );
        }
    }

    #[test]
    fn the_policy_may_come_before_or_after_the_tls_roots() {
        for node_type in node_types() {
            for policy_first in [true, false] {
                assert_eq!(
                    build_error(
                        node_type,
                        Some(DirectPathPolicy::CONSERVATIVE),
                        policy_first
                    ),
                    None,
                    "{node_type:?}, policy first: {policy_first}"
                );
            }
        }
    }

    #[test]
    fn a_policy_that_cannot_hold_a_quic_path_is_refused() {
        let unholdable = DirectPathPolicy {
            probe_interval: Duration::from_secs(10),
            probe_timeout: Duration::from_secs(10),
            ack_timeout: Duration::from_secs(10),
        };
        assert_eq!(
            build_error(NodeType::Peer, Some(unholdable), false),
            Some(ErrorCode::NodeDirectPathInvalid)
        );
    }
}
