//! A server's keep-alive policy is required configuration: [`NodeBuilder::build`] refuses a
//! server node without one, and a peer node with one. There is no default: how soon a server
//! gives up on a silent client is the operator's choice (see [`KeepAlivePolicy`]).

use super::NodeBuilder;
use crate::prelude::{
    KeepAlivePolicy, NodeType, PlatformOps, Ratchet, ServerOnlySessionInitSettings,
};
use citadel_io::ErrorCode;

impl<R: Ratchet, T: PlatformOps> NodeBuilder<R, T> {
    /// How soon this server probes a client it has not heard from, and gives up on it (see
    /// [`KeepAlivePolicy`]). Required for [`NodeType::Server`]; refused on a peer.
    pub fn with_server_keep_alive(&mut self, policy: KeepAlivePolicy) -> &mut Self {
        self.server_keep_alive = Some(policy);
        self
    }
}

pub(super) fn check_server_keep_alive(
    node_type: Option<&NodeType>,
    policy: Option<&KeepAlivePolicy>,
) -> Result<(), citadel_io::NetworkError> {
    let is_server = matches!(node_type, Some(NodeType::Server(_)));
    match (is_server, policy) {
        (true, None) => Err(citadel_io::error!(ErrorCode::NodeServerKeepAliveMissing)),
        (false, Some(_)) => Err(citadel_io::error!(ErrorCode::NodeServerKeepAliveNotServer)),
        _ => Ok(()),
    }
}

/// The server-only session settings with the policy folded in. A peer has neither.
pub(super) fn with_keep_alive(
    settings: Option<ServerOnlySessionInitSettings>,
    policy: Option<KeepAlivePolicy>,
) -> Option<ServerOnlySessionInitSettings> {
    match policy {
        Some(policy) => {
            let mut settings = settings.unwrap_or_default();
            settings.keep_alive = Some(policy);
            Some(settings)
        }
        None => settings,
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
mod tests {
    use crate::builder::node_builder::DefaultNodeBuilder;
    use crate::prefabs::server::empty::EmptyKernel;
    use crate::prelude::NodeType;
    use crate::test_common::{
        localhost_keep_alive, localhost_path_policy, localhost_server_limits,
        LOCALHOST_STUN_SERVERS,
    };
    use citadel_io::ErrorCode;

    fn build_error(node_type: NodeType, with_policy: bool) -> Option<ErrorCode> {
        let mut builder = DefaultNodeBuilder::default();
        let _ = builder
            .with_node_type(node_type)
            .with_link_manager(crate::prelude::LinkManagerMode::Legacy)
            .with_max_security_level(crate::test_common::localhost_max_security_level())
            .with_stun_servers(LOCALHOST_STUN_SERVERS);
        if node_type.is_server() {
            let _ = builder
                .with_path_policy(localhost_path_policy())
                .with_server_limits(localhost_server_limits());
        }
        if with_policy {
            let _ = builder.with_server_keep_alive(localhost_keep_alive());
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

    #[test]
    fn a_server_without_a_keep_alive_policy_is_refused() {
        let server = NodeType::server("127.0.0.1:0").unwrap();
        assert_eq!(
            build_error(server, false),
            Some(ErrorCode::NodeServerKeepAliveMissing)
        );
        assert_eq!(build_error(server, true), None);
    }

    #[test]
    fn a_peer_with_a_keep_alive_policy_is_refused() {
        assert_eq!(
            build_error(NodeType::Peer, true),
            Some(ErrorCode::NodeServerKeepAliveNotServer)
        );
        assert_eq!(build_error(NodeType::Peer, false), None);
    }

    #[test]
    fn the_policy_reaches_the_servers_sessions() {
        let given = super::with_keep_alive(None, Some(localhost_keep_alive()));
        assert_eq!(given.unwrap().keep_alive, Some(localhost_keep_alive()));
        assert!(super::with_keep_alive(None, None).is_none());
    }
}
