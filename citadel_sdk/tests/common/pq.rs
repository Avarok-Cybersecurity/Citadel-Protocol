//! Shared harness for the post-quantum sign-in suites: a server whose account manager the test
//! can read, with chosen sign-in settings, Argon2 parameters and backend.

use crate::common::group::{Events, GroupTestKernel};
use citadel_io::tokio;
use citadel_io::tokio::sync::Mutex;
use citadel_sdk::prelude::*;
use citadel_sdk::test_common::server_test_node;
use citadel_user::auth::pq::oprf::OprfSeed;
use citadel_user::auth::pq::record::KsfParams;
use citadel_user::auth::pq::server::PqAuthServerSettings;
use citadel_user::server_misc_settings::ServerMiscSettings;
use futures::StreamExt;
use std::net::SocketAddr;
use std::sync::Arc;
use uuid::Uuid;

pub const PASSWORD: &str = "correct horse battery";

pub type Slot = Arc<Mutex<Option<NodeRemote<StackedRatchet>>>>;

pub fn pq_settings() -> ServerMiscSettings {
    pq_settings_throttled(ThrottlePolicy::RECOMMENDED)
}

pub fn pq_settings_throttled(throttle: ThrottlePolicy) -> ServerMiscSettings {
    ServerMiscSettings {
        pq_sign_in: Some(
            PqAuthServerSettings::new(OprfSeed::generate(), KsfParams::FLOOR, throttle)
                .and_then(|settings| settings.with_security_key_rp_id("localhost"))
                .unwrap(),
        ),
        ..Default::default()
    }
}

/// Parameters every Argon2 call refuses.
pub fn poisoned_argon() -> ArgonDefaultServerSettings {
    ArgonDefaultServerSettings {
        lanes: 0,
        ..Default::default()
    }
}

pub fn server(
    misc: ServerMiscSettings,
    argon: Option<ArgonDefaultServerSettings>,
    backend: Option<BackendType>,
) -> (impl std::future::Future<Output = ()>, SocketAddr, Slot) {
    let (node, addr, slot, _) = server_watched(misc, argon, backend);
    (node, addr, slot)
}

/// What the server app itself was told (`NodeResult`s the server's kernel received).
pub type EventSlot = Arc<Mutex<Option<Events>>>;

/// [`server`], also keeping what the server's kernel receives.
pub fn server_watched(
    misc: ServerMiscSettings,
    argon: Option<ArgonDefaultServerSettings>,
    backend: Option<BackendType>,
) -> (
    impl std::future::Future<Output = ()>,
    SocketAddr,
    Slot,
    EventSlot,
) {
    let slot: Slot = Arc::new(Mutex::new(None));
    let events: EventSlot = Arc::new(Mutex::new(None));
    let kernel = {
        let (slot, events) = (slot.clone(), events.clone());
        GroupTestKernel::new(
            move |remote: NodeRemote<StackedRatchet>, received: Events| async move {
                *slot.lock().await = Some(remote);
                *events.lock().await = Some(received);
                Ok(())
            },
        )
    };
    let (node, addr) = server_test_node(kernel, |builder| {
        let _ = builder.with_server_misc_settings(misc);
        if let Some(argon) = argon {
            let _ = builder.with_server_argon_settings(argon);
        }
        if let Some(backend) = backend {
            let _ = builder.with_backend(backend);
        }
    });
    (
        async move { node.await.map(|_| ()).unwrap() },
        addr,
        slot,
        events,
    )
}

pub fn username(tag: &str) -> String {
    format!("{tag}_{}", &Uuid::new_v4().to_string()[..8])
}

pub async fn login(
    remote: &NodeRemote<StackedRatchet>,
    user: &str,
    password: &str,
) -> Result<CitadelClientServerConnection<StackedRatchet>, NetworkError> {
    remote
        .connect_with_defaults(
            AuthenticationRequest::credentialed(user.to_string(), password),
            CertVerification::SelfSignedAccepted,
        )
        .await
}

/// Registers the legacy way (no password handed over for post-quantum sign-in), as a client
/// below 0.12 would.
pub async fn register_legacy(
    remote: &NodeRemote<StackedRatchet>,
    server_addr: SocketAddr,
    user: &str,
) -> Result<(), NetworkError> {
    let request = NodeRequest::RegisterToHypernode(RegisterToHypernode {
        remote_addr: server_addr,
        proposed_credentials: ProposedCredentials::new_register(user, user, PASSWORD.into())
            .await?,
        static_security_settings: citadel_sdk::prelude::default_session_security_settings(),
        session_password: Default::default(),
        endpoint: None,
        password: None,
        cert_verification: CertVerification::SelfSignedAccepted,
        admission: None,
        recovery_domain: None,
    });
    let mut results = remote.send_callback_subscription(request).await?;
    while let Some(result) = results.next().await {
        match result.into_result()? {
            NodeResult::RegisterOkay(_) => return Ok(()),
            NodeResult::RegisterFailure(failure) => {
                return Err(NetworkError::msg(failure.error_message))
            }
            _ => {}
        }
    }
    Err(NetworkError::msg("registration ended without an answer"))
}

/// What the server stores for `user`.
#[derive(Debug)]
pub struct ServerRecord {
    pub post_quantum: bool,
    pub argon: bool,
}

pub async fn server_mode(slot: &Slot, user: &str) -> ServerRecord {
    let remote = slot.lock().await.clone().expect("server remote loaded");
    let cnac = remote
        .account_manager()
        .get_client_by_username(user)
        .await
        .unwrap()
        .expect("the server has the account");
    let mode = cnac.auth_store();
    ServerRecord {
        post_quantum: mode.pq_record().is_some(),
        argon: mode.argon_container().is_some(),
    }
}

/// Another device: a client node with its own, empty account store, run alongside `server` (the
/// returned future runs both). Its remote arrives once it starts; it runs until the test ends.
pub fn with_device(
    server: impl std::future::Future<Output = ()>,
) -> (
    impl std::future::Future<Output = ()>,
    tokio::sync::oneshot::Receiver<NodeRemote<StackedRatchet>>,
) {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let kernel = GroupTestKernel::new(move |remote: NodeRemote<StackedRatchet>, _: Events| {
        let _ = tx.send(remote);
        std::future::pending::<Result<(), NetworkError>>()
    });
    let node = citadel_sdk::test_common::node_builder()
        .with_link_manager(LinkManagerMode::Legacy)
        .with_backend(BackendType::InMemory)
        .with_stun_servers(citadel_sdk::test_common::LOCALHOST_STUN_SERVERS)
        .with_direct_path(citadel_sdk::prelude::DirectPathPolicy::CONSERVATIVE)
        .with_max_security_level(citadel_sdk::test_common::localhost_max_security_level())
        .build(kernel)
        .unwrap();
    let both = async move {
        tokio::select! {
            _ = server => {}
            res = node => panic!("the other device ended: {:?}", res.err()),
        }
    };
    (both, rx)
}

/// Runs `client` against `server` until the client finishes.
pub async fn run<F, Fut>(server: impl std::future::Future<Output = ()>, client: F)
where
    F: FnOnce(NodeRemote<StackedRatchet>, Events) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<(), NetworkError>> + Send + 'static,
{
    let client = citadel_sdk::test_common::node_builder()
        .with_link_manager(LinkManagerMode::Legacy)
        .with_stun_servers(citadel_sdk::test_common::LOCALHOST_STUN_SERVERS)
        .with_direct_path(citadel_sdk::prelude::DirectPathPolicy::CONSERVATIVE)
        .with_max_security_level(citadel_sdk::test_common::localhost_max_security_level())
        .build(GroupTestKernel::new(client))
        .unwrap();
    tokio::select! {
        _ = server => panic!("the server ended first"),
        res = client => { res.unwrap(); }
    }
}
