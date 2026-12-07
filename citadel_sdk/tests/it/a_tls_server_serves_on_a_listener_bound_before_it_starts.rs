#![cfg(not(target_family = "wasm"))]
//! A TLS server can be handed a socket its caller bound to port 0, so a harness never picks a
//! "free" port and binds it later, which another process can take in between. A client dials the
//! listener's address without waiting for the server to start: the socket is already listening.

#[cfg(all(test, feature = "localhost-testing"))]
mod tests {
    use crate::common::group::{Events, GroupTestKernel};
    use citadel_io::tokio;
    use citadel_sdk::prefabs::server::empty::EmptyKernel;
    use citadel_sdk::prelude::*;
    use citadel_sdk::test_common::server_test_node;
    use uuid::Uuid;

    #[tokio::test(flavor = "multi_thread")]
    async fn a_client_connects_over_tls_to_a_listener_bound_before_the_server_starts() {
        citadel_logging::setup_log();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let tls = NativeSecureConfig::self_signed()
            .unwrap()
            .with_std_listener(listener)
            .unwrap();
        let (server, _) = server_test_node(EmptyKernel::<StackedRatchet>::default(), |b| {
            let _ = b
                .with_node_type(NodeType::Server(addr))
                .with_underlying_protocol(ServerMode::OrderedReliableSecure(tls));
        });

        let (tx, rx) = tokio::sync::oneshot::channel();
        let body = move |remote: NodeRemote<StackedRatchet>, _: Events| async move {
            let connected = remote
                .connect_with_defaults(
                    AuthenticationRequest::transient(Uuid::new_v4(), addr),
                    CertVerification::SelfSignedAccepted,
                )
                .await
                .map(drop)
                .map_err(|err| err.into_string());
            let _ = tx.send(connected);
            remote.shutdown().await
        };
        let client = citadel_sdk::test_common::node_builder()
            .with_link_manager(LinkManagerMode::Legacy)
            .with_stun_servers(citadel_sdk::test_common::LOCALHOST_STUN_SERVERS)
            .with_direct_path(DirectPathPolicy::CONSERVATIVE)
            .with_max_security_level(citadel_sdk::test_common::localhost_max_security_level())
            .build(GroupTestKernel::new(body))
            .unwrap();
        tokio::select! {
            res = server => panic!("the server ended first: {:?}", res.map(drop)),
            res = client => { res.unwrap(); }
        }
        rx.await
            .expect("the client reported nothing")
            .expect("the client could not connect over TLS");
    }
}
