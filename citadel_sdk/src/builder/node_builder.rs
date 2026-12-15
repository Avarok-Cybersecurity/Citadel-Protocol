//! Node Builder API for Citadel Protocol
//!
//! This module provides a builder pattern interface for constructing and configuring Citadel network nodes.
//! The builder supports creating both peer and server nodes with customizable settings for security,
//! networking, and backend storage.
//!
//! # Features
//! - Flexible node type configuration (Peer/Server)
//! - Multiple backend storage options (In-memory, Filesystem, SQL with enterprise feature)
//! - Customizable security settings (TLS, certificates)
//! - Google services integration (optional)
//! - STUN servers for NAT traversal: required for every node, with no default list
//! - The link mode ([`NodeBuilder::with_link_manager`]): required for every node, with no default
//! - Server authentication via pre-shared keys
//!
//! # Example
//! ```rust
//! use citadel_sdk::prelude::*;
//! use std::net::SocketAddr;
//! use std::str::FromStr;
//!
//! // Create a basic server node
//! let builder = DefaultNodeBuilder::default()
//!     .with_link_manager(LinkManagerMode::Legacy)
//!     .with_node_type(NodeType::Server(SocketAddr::from_str("0.0.0.0:25021").unwrap()))
//!     .with_stun_servers(["stun1.example.com:3478", "stun2.example.com:3478", "stun3.example.com:3478"]).with_direct_path(citadel_sdk::prelude::PRODUCTION_DIRECT_PATH_POLICY)
//!     .with_max_security_level(MaxSecurityLevel::new(SecurityLevel::Extreme).unwrap())
//!     .with_backend(BackendType::InMemory);
//! ```
//!
//! # Important Notes
//! - Every node requires at least three distinct STUN servers ([`NodeBuilder::with_stun_servers`])
//! - Server nodes require a valid bind address
//! - Default backend is filesystem-based when the "filesystem" feature is enabled
//! - TLS is enabled by default with self-signed certificates
//! - When using Google services, both services JSON and database config must be set
//!
//! # Related Components
//! - [`NetKernel`]: Core networking kernel that processes node operations
//! - [`KernelExecutor`]: Executor for running the network kernel
//! - [`BackendType`]: Storage backend configurations

use citadel_proto::prelude::*;

use citadel_io::ServerMode;
use citadel_proto::kernel::KernelExecutorArguments;
use citadel_proto::macros::{ContextRequirements, LocalContextRequirements};
use citadel_types::crypto::{HeaderObfuscatorSettings, PreSharedKey};
use futures::Future;
use std::fmt::{Debug, Formatter};
use std::marker::PhantomData;
use std::pin::Pin;
use std::task::{Context, Poll};

/// Used to construct a running client/peer or server instance
pub struct NodeBuilder<R: Ratchet = StackedRatchet, T: PlatformOps = DefaultTransport> {
    hypernode_type: Option<NodeType>,
    underlying_protocol: Option<ServerMode<T>>,
    backend_type: Option<BackendType>,
    server_argon_settings: Option<ArgonDefaultServerSettings>,
    #[cfg(feature = "google-services")]
    services: Option<ServicesConfig>,
    server_misc_settings: Option<ServerMiscSettings>,
    transient_accounts: Option<bool>,
    client_tls_config: Option<T::ClientConfig>,
    kernel_executor_settings: Option<KernelExecutorSettings>,
    stun_servers: Option<Vec<String>>,
    turn_servers: Option<Vec<TurnServerConfig>>,
    local_only_server_settings: Option<ServerOnlySessionInitSettings>,
    path_policy: Option<PathPolicy>,
    direct_path: Option<citadel_proto::prelude::DirectPathPolicy>,
    server_limits: Option<ServerLimits>,
    group_mail_limits: Option<citadel_proto::prelude::GroupMailLimits>,
    group_log_limits: Option<citadel_proto::prelude::GroupLogLimits>,
    server_keep_alive: Option<citadel_proto::prelude::KeepAlivePolicy>,
    max_security_level: Option<citadel_types::crypto::MaxSecurityLevel>,
    revfs_keys: Option<citadel_proto::prelude::RevfsKeys>,
    p2p_kex_identity: Option<citadel_proto::prelude::P2pKexIdentities>,
    websocket_listener: Option<citadel_io::WebSocketListen>,
    webtransport: citadel_io::WebTransportSetup,
    injected_listener: Option<T::Listener>,
    link_mode: Option<LinkManagerMode>,
    direct_transports: citadel_proto::prelude::DirectTransports,
    #[cfg(target_family = "wasm")]
    serverless_config: Option<ServerlessConfig>,
    _ratchet: PhantomData<R>,
    _transport: PhantomData<T>,
}

/// Default node builder type using platform-appropriate transport
pub type DefaultNodeBuilder = NodeBuilder<StackedRatchet, DefaultTransport>;
/// Lightweight node builder using `MonoRatchet` for reduced cryptographic overhead
pub type LightweightNodeBuilder = NodeBuilder<MonoRatchet, DefaultTransport>;

impl<R: Ratchet, T: PlatformOps> Default for NodeBuilder<R, T> {
    fn default() -> Self {
        Self {
            hypernode_type: None,
            underlying_protocol: None,
            backend_type: None,
            server_argon_settings: None,
            #[cfg(feature = "google-services")]
            services: None,
            server_misc_settings: None,
            transient_accounts: None,
            client_tls_config: None,
            kernel_executor_settings: None,
            stun_servers: None,
            turn_servers: None,
            local_only_server_settings: None,
            path_policy: None,
            direct_path: None,
            server_limits: None,
            group_mail_limits: None,
            group_log_limits: None,
            server_keep_alive: None,
            max_security_level: None,
            revfs_keys: None,
            p2p_kex_identity: None,
            websocket_listener: None,
            webtransport: citadel_io::WebTransportSetup::NONE,
            injected_listener: None,
            link_mode: None,
            direct_transports: citadel_proto::prelude::DirectTransports::PLATFORM,
            #[cfg(target_family = "wasm")]
            serverless_config: None,
            _ratchet: Default::default(),
            _transport: Default::default(),
        }
    }
}

/// An awaitable future whose return value propagates any internal protocol or kernel-level errors
pub struct NodeFuture<'a, K> {
    inner: Pin<Box<dyn FutureContextRequirements<'a, Result<K, NetworkError>>>>,
    _pd: PhantomData<fn() -> K>,
}

#[cfg(all(feature = "multi-threaded", not(target_arch = "wasm32")))]
trait FutureContextRequirements<'a, Output>:
    Future<Output = Output> + Send + LocalContextRequirements<'a>
{
}
#[cfg(all(feature = "multi-threaded", not(target_arch = "wasm32")))]
impl<'a, T: Future<Output = Output> + Send + LocalContextRequirements<'a>, Output>
    FutureContextRequirements<'a, Output> for T
{
}

#[cfg(any(not(feature = "multi-threaded"), target_arch = "wasm32"))]
trait FutureContextRequirements<'a, Output>:
    Future<Output = Output> + LocalContextRequirements<'a>
{
}
#[cfg(any(not(feature = "multi-threaded"), target_arch = "wasm32"))]
impl<'a, T: Future<Output = Output> + LocalContextRequirements<'a>, Output>
    crate::builder::node_builder::FutureContextRequirements<'a, Output> for T
{
}

impl<K> Debug for NodeFuture<'_, K> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "NodeFuture")
    }
}

impl<K> Future for NodeFuture<'_, K> {
    type Output = Result<K, NetworkError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.inner.as_mut().poll(cx)
    }
}

impl<R: Ratchet + ContextRequirements, T: PlatformOps> NodeBuilder<R, T> {
    /// Returns a future that represents the both the protocol and kernel execution
    pub fn build<'a, 'b: 'a, K: NetKernel<R> + 'b>(
        &'a mut self,
        kernel: K,
    ) -> anyhow::Result<NodeFuture<'b, K>> {
        self.check()?;
        let max_security_level = required_max_security_level(self.max_security_level)?;
        let revfs_keys = self.revfs_keys.clone();
        let p2p_kex_identity = self.p2p_kex_identity.clone();
        let hypernode_type = self.hypernode_type.take().unwrap_or_default();
        let backend_type = match self.backend_type.take() {
            Some(backend_type) => backend_type,
            None => BackendType::platform_default()?,
        };
        let server_argon_settings = self.server_argon_settings.take();
        #[cfg(feature = "google-services")]
        let server_services_cfg = self.services.take();
        #[cfg(not(feature = "google-services"))]
        let server_services_cfg = None;
        let server_misc_settings =
            with_transient_accounts(self.server_misc_settings.take(), self.transient_accounts)?;
        let client_config = self.client_tls_config.take();
        let kernel_executor_settings = self.kernel_executor_settings.take().unwrap_or_default();
        let stun_servers = StunServers::required(self.stun_servers.take())?;
        let direct_path = required_direct_path(self.direct_path)?;
        let turn_servers = self.turn_servers.take();
        let underlying_proto = self.underlying_protocol.take();
        let server_only_session_init_settings = with_keep_alive(
            &hypernode_type,
            server_settings(
                with_limits(
                    self.local_only_server_settings.take(),
                    self.server_limits.take(),
                    self.group_mail_limits.take(),
                    self.group_log_limits.take(),
                ),
                self.path_policy.take(),
            ),
            self.server_keep_alive.take(),
        );
        let websocket_listener = self.websocket_listener.take();
        let webtransport =
            std::mem::replace(&mut self.webtransport, citadel_io::WebTransportSetup::NONE);
        let injected_listener = self.injected_listener.take();
        let link_mode = required_link_mode(self.link_mode.take())?;
        let direct_transports = self.direct_transports;
        #[cfg(target_family = "wasm")]
        let serverless_config = self.serverless_config.take();

        Ok(NodeFuture {
            _pd: Default::default(),
            inner: Box::pin(async move {
                let underlying_proto = match underlying_proto {
                    Some(proto) => proto,
                    None => T::default_server_config().await.map_err(|err| {
                        citadel_io::error!(
                            citadel_io::ErrorCode::NodeDefaultServerConfigFailed,
                            err.to_string()
                        )
                    })?,
                };

                T::config_warnings(&underlying_proto);

                // Serverless mode: perform signaling and override node
                // type, listener, and client config based on assigned role.
                #[cfg(target_family = "wasm")]
                let (pre_built_listener, client_config, hypernode_type) = if let Some(sl_config) =
                    serverless_config
                {
                    let conn = establish_serverless_connection(
                        sl_config.signaling.as_ref(),
                        &sl_config.room_token,
                        &sl_config.ice_servers,
                        sl_config.poll_interval_ms,
                        sl_config.timeout_ms,
                    )
                    .await
                    .map_err(|e: std::io::Error| NetworkError::generic(e.to_string()))?;

                    T::setup_serverless_transport(conn.stream, conn.is_server_role, client_config)
                } else {
                    (injected_listener, client_config, hypernode_type)
                };

                #[cfg(not(target_family = "wasm"))]
                let pre_built_listener = injected_listener;

                log::trace!(target: "citadel", "[NodeBuilder] Checking Tokio runtime ...");
                #[cfg_attr(
                    target_family = "wasm",
                    expect(
                        clippy::let_unit_value,
                        reason = "the browser has no runtime handle: `rt` is `()` there"
                    )
                )]
                let rt = citadel_io::try_current_runtime().map_err(NetworkError::generic)?;
                log::trace!(target: "citadel", "[NodeBuilder] Creating account manager ...");
                let account_manager = AccountManager::new(
                    backend_type,
                    server_argon_settings,
                    server_services_cfg,
                    server_misc_settings,
                )
                .await?;

                let args: KernelExecutorArguments<_, _, T> = KernelExecutorArguments {
                    rt,
                    hypernode_type,
                    account_manager,
                    kernel,
                    underlying_proto,
                    client_config,
                    kernel_executor_settings,
                    stun_servers,
                    turn_servers,
                    direct_path,
                    max_security_level,
                    revfs_keys,
                    p2p_kex_identity,
                    server_only_session_init_settings,
                    websocket_listener,
                    webtransport,
                    pre_built_listener,
                    link_mode,
                    direct_transports,
                };

                log::trace!(target: "citadel", "[NodeBuilder] Creating KernelExecutor ...");
                let kernel_executor = KernelExecutor::<_, R>::new(args).await?;
                log::trace!(target: "citadel", "[NodeBuilder] Executing kernel");
                kernel_executor.execute().await
            }),
        })
    }

    /// Defines the node type. By default, Peer is used. If a server is desired, a bind address is expected
    /// ```
    /// use citadel_sdk::prelude::{DefaultNodeBuilder, LinkManagerMode};
    /// use citadel_proto::prelude::NodeType;
    ///
    /// DefaultNodeBuilder::default().with_link_manager(LinkManagerMode::Legacy).with_node_type(NodeType::server("0.0.0.0:25021").unwrap());
    /// ```
    pub fn with_node_type(&mut self, node_type: NodeType) -> &mut Self {
        self.hypernode_type = Some(node_type);
        self
    }

    /// Sets the backend used to synchronize client account information. By default, uses the filesystem.
    /// When the enterprise feature is set, a SQL database (MySQL, PostgreSQL, SQLite) is available. Using a single SQL cluster can be used in combination with
    /// a cluster of load-balancing running ['NetKernel']'s on different IPs to construct scaled applications
    pub fn with_backend(&mut self, backend_type: BackendType) -> &mut Self {
        self.backend_type = Some(backend_type);
        self
    }

    /// Sets the desired settings for the [`KernelExecutor`]
    pub fn with_kernel_executor_settings(
        &mut self,
        kernel_executor_settings: KernelExecutorSettings,
    ) -> &mut Self {
        self.kernel_executor_settings = Some(kernel_executor_settings);
        self
    }

    /// Attaches custom Argon settings for password hashing at the server
    pub fn with_server_argon_settings(
        &mut self,
        settings: ArgonDefaultServerSettings,
    ) -> &mut Self {
        self.server_argon_settings = Some(settings);
        self
    }

    /// Attaches a google services json path, allowing the use of Google Auth and other dependent services like Realtime Database for android/IOS messaging. Required when using [`Self::with_google_realtime_database_config`]
    #[cfg(feature = "google-services")]
    pub fn with_google_services_json_path<V: Into<String>>(&mut self, path: V) -> &mut Self {
        let cfg = self.get_or_create_services();
        cfg.google_services_json_path = Some(path.into());
        self
    }

    /// Attaches miscellaneous server settings (e.g., credential requirements, post-quantum
    /// sign-in). Whether transient accounts are allowed is better said with
    /// [`Self::with_transient_accounts`]; see there for how the two combine.
    pub fn with_server_misc_settings(&mut self, misc_settings: ServerMiscSettings) -> &mut Self {
        self.server_misc_settings = Some(misc_settings);
        self
    }

    /// Creates a Google Realtime Database configuration given the project URL and API Key. Requires the use of [`Self::with_google_services_json_path`] to allow minting of JsonWebTokens
    /// at the central server
    #[cfg(feature = "google-services")]
    pub fn with_google_realtime_database_config<V: Into<String>, W: Into<String>>(
        &mut self,
        url: V,
        api_key: W,
    ) -> &mut Self {
        let cfg = self.get_or_create_services();
        cfg.google_rtdb = Some(RtdbConfig {
            url: url.into(),
            api_key: api_key.into(),
        });
        self
    }

    /// Sets the underlying protocol / server configuration for the transport.
    /// Default: TLS transport w/ self-signed cert (for NativeIO)
    pub fn with_underlying_protocol(&mut self, proto: ServerMode<T>) -> &mut Self {
        self.underlying_protocol = Some(proto);
        self
    }

    /// Sets the client-side transport configuration.
    pub fn with_client_config(&mut self, config: T::ClientConfig) -> &mut Self {
        self.client_tls_config = Some(config);
        self
    }

    #[cfg(feature = "google-services")]
    fn get_or_create_services(&mut self) -> &mut ServicesConfig {
        if self.services.is_some() {
            self.services.as_mut().unwrap()
        } else {
            let cfg = ServicesConfig::default();
            self.services = Some(cfg);
            self.services.as_mut().unwrap()
        }
    }

    /// The STUN servers this node learns its NAT mapping from: required, for every node type.
    /// There is no default list; [`Self::build`] refuses a builder without one, and refuses a
    /// list of fewer than [`MIN_STUN_SERVERS`] distinct `host:port` endpoints (see
    /// [`StunServers::new`]).
    pub fn with_stun_servers<V: Into<String>, S: Into<Vec<V>>>(&mut self, servers: S) -> &mut Self {
        self.stun_servers = Some(servers.into().into_iter().map(|t| t.into()).collect());
        self
    }

    /// Specifies TURN servers for relay-based NAT traversal.
    ///
    /// TURN servers relay traffic when direct peer-to-peer connections fail
    /// due to restrictive NAT configurations. On WASM targets, these are
    /// passed as ICE servers to the WebRTC peer connection.
    pub fn with_turn_servers<S: Into<Vec<TurnServerConfig>>>(&mut self, servers: S) -> &mut Self {
        self.turn_servers = Some(servers.into());
        self
    }

    /// Adds an optional WebSocket listener to a server node.
    ///
    /// When set, the server will accept both its primary transport (TCP/TLS/QUIC)
    /// AND WebSocket connections on the specified address. This enables browser
    /// clients (via WASM) to connect to the same server.
    ///
    /// Has no effect on client/peer nodes.
    pub fn with_websocket_listener(&mut self, addr: std::net::SocketAddr) -> &mut Self {
        self.websocket_listener = Some(citadel_io::WebSocketListen::Addr(addr));
        self
    }

    /// Like [`Self::with_websocket_listener`], but accepts on a socket the caller already bound.
    /// The port is held from the caller's bind onward, so nothing else can take it before the
    /// node starts.
    pub fn with_bound_websocket_listener(&mut self, listener: std::net::TcpListener) -> &mut Self {
        self.websocket_listener = Some(citadel_io::WebSocketListen::Bound(listener));
        self
    }

    /// Serves a server node from a listener the host feeds, instead of binding one. The node
    /// accepts whatever connections the listener yields and never opens a socket of its own; the
    /// bind address given to [`NodeType::Server`] is only recorded. On WASM this is how a server
    /// runs where the host accepts sockets itself — see `WasmListener::injected`.
    ///
    /// Only meaningful for [`NodeType::Server`]; `build` refuses it on a peer.
    pub fn with_injected_listener(&mut self, listener: T::Listener) -> &mut Self {
        self.injected_listener = Some(listener);
        self
    }

    /// Enables serverless browser-to-browser mode. Both peers run identical code;
    /// one is automatically assigned the server role and the other the client role
    /// via deterministic signaling through the provided [`ServerlessConfig`].
    ///
    /// When set, `hypernode_type`, `underlying_protocol`, and `client_config` are
    /// determined automatically after signaling completes.
    #[cfg(target_family = "wasm")]
    pub fn with_no_central_server(&mut self, config: ServerlessConfig) -> &mut Self {
        self.serverless_config = Some(config);
        self
    }

    /// Sets the pre-shared key for the server. Only a server should set this value
    /// If no value is set, any client can connect to the server. If a pre-shared key
    /// is specified, the client must have the matching pre-shared key in order to
    /// register and connect with the server.
    pub fn with_server_password<V: Into<PreSharedKey>>(&mut self, password: V) -> &mut Self {
        let mut server_only_settings = self.local_only_server_settings.clone().unwrap_or_default();
        server_only_settings.declared_pre_shared_key = Some(password.into());
        self.local_only_server_settings = Some(server_only_settings);
        self
    }

    /// Sets the header obfuscator settings for the server
    pub fn with_server_declared_header_obfuscation<V: Into<HeaderObfuscatorSettings>>(
        &mut self,
        header_obfuscator_settings: V,
    ) -> &mut Self {
        let mut server_only_settings = self.local_only_server_settings.clone().unwrap_or_default();
        server_only_settings.declared_header_obfuscation_setting =
            header_obfuscator_settings.into();
        self.local_only_server_settings = Some(server_only_settings);
        self
    }

    fn check(&self) -> anyhow::Result<()> {
        check_path_policy(self.hypernode_type.as_ref(), self.path_policy.as_ref())?;
        check_transient_accounts(self.hypernode_type.as_ref(), self.transient_accounts)?;
        check_server_limits(
            self.hypernode_type.as_ref(),
            self.server_limits.as_ref(),
            self.group_mail_limits.is_some() || self.group_log_limits.is_some(),
        )?;
        check_server_keep_alive(
            self.hypernode_type.as_ref(),
            self.server_keep_alive.as_ref(),
        )?;
        if self.injected_listener.is_some()
            && !matches!(self.hypernode_type, Some(NodeType::Server(_)))
        {
            return Err(anyhow::Error::msg(
                "An injected listener requires NodeType::Server",
            ));
        }

        #[cfg(feature = "google-services")]
        if let Some(svc) = self.services.as_ref() {
            if svc.google_rtdb.is_some() && svc.google_services_json_path.is_none() {
                return Err(anyhow::Error::msg(
                    "Google realtime database is enabled, yet, a services path is not provided",
                ));
            }
        }

        Ok(())
    }
}

/// NativeIO-specific builder methods for TLS certificate configuration
#[cfg(not(target_family = "wasm"))]
impl<R: Ratchet + ContextRequirements> NodeBuilder<R, NativeIO> {
    /// The roots and verifier a connection that requires verification checks a server against
    /// (each connection chooses, see [`CertVerification`](crate::prelude::CertVerification)).
    fn set_client_rustls_config(
        &mut self,
        config: std::sync::Arc<citadel_proto::re_imports::RustlsClientConfig>,
    ) {
        self.client_tls_config = Some(citadel_proto::re_imports::NativeClientConfig::new(config));
    }

    /// Loads the accepted cert chain stored by the local operating system
    /// If a custom set of certs is required, run [`Self::with_custom_certs`]
    /// This is the default if no client TLS config is specified
    pub async fn with_native_certs(&mut self) -> anyhow::Result<&mut Self> {
        let certs = citadel_proto::re_imports::load_native_certs_async().await?;
        let cfg = citadel_proto::re_imports::cert_vec_to_secure_client_config(&certs)?;
        self.set_client_rustls_config(std::sync::Arc::new(cfg));
        Ok(self)
    }

    /// The roots a connection that requires verification checks a server against, from `source`:
    /// all the roots it gives, or `TrustStoreUnavailable` when it could not give them all.
    pub fn with_root_source(
        &mut self,
        source: &impl citadel_proto::re_imports::RootSource,
    ) -> anyhow::Result<&mut Self> {
        let certs = citadel_proto::re_imports::trust_store(source)?;
        let cfg = citadel_proto::re_imports::cert_vec_to_secure_client_config(&certs)?;
        self.set_client_rustls_config(std::sync::Arc::new(cfg));
        Ok(self)
    }

    /// The client takes any server certificate unverified. A connection that requires a verified
    /// certificate (`CertVerification::Required`) is refused on such a node before it dials,
    /// with `CertVerificationUnavailable`. This is not recommended
    pub fn with_insecure_skip_cert_verification(&mut self) -> &mut Self {
        self.client_tls_config =
            Some(citadel_proto::re_imports::NativeClientConfig::accepting_any_certificate());
        self
    }

    /// Loads a custom list of certs into the acceptable certificate list. Connections that present server certificates
    /// that are outside of this list during the handshake process are refused
    pub fn with_custom_certs<V: AsRef<[u8]>>(
        &mut self,
        custom_certs: &[V],
    ) -> anyhow::Result<&mut Self> {
        let cfg = citadel_proto::re_imports::create_rustls_client_config(custom_certs)?;
        self.set_client_rustls_config(std::sync::Arc::new(cfg));
        Ok(self)
    }

    /// The file should be a PEM formatted certificate
    #[cfg(feature = "std")]
    pub async fn with_pem_file<P: AsRef<std::path::Path>>(
        &mut self,
        path: P,
    ) -> anyhow::Result<&mut Self> {
        use citadel_wire::exports::{Certificate, PemObject};
        let mut der = std::io::Cursor::new(citadel_io::tokio::fs::read(path).await?);
        let certs: Vec<Certificate<'static>> =
            Certificate::pem_reader_iter(&mut der).collect::<Result<Vec<_>, _>>()?;
        let cfg = citadel_proto::re_imports::create_rustls_client_config(&certs)?;
        self.set_client_rustls_config(std::sync::Arc::new(cfg));
        Ok(self)
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
mod tests {
    use crate::builder::node_builder::DefaultNodeBuilder;
    use crate::prefabs::server::empty::EmptyKernel;
    use crate::prelude::{BackendType, NodeType};
    use citadel_io::tokio;
    use citadel_proto::prelude::{
        KernelExecutorSettings, NativeIO, NativeP2PConfig, NativeSecureConfig, ServerMode,
    };
    use rstest::rstest;
    use std::str::FromStr;

    #[test]
    #[cfg(feature = "google-services")]
    fn okay_config() {
        let _ = DefaultNodeBuilder::default()
            .with_max_security_level(crate::test_common::localhost_max_security_level())
            .with_link_manager(crate::prelude::LinkManagerMode::Legacy)
            .with_google_realtime_database_config("123", "456")
            .with_google_services_json_path("abc")
            .build(EmptyKernel::default())
            .unwrap();
    }

    #[test]
    #[cfg(feature = "google-services")]
    fn bad_config() {
        assert!(DefaultNodeBuilder::default()
            .with_link_manager(crate::prelude::LinkManagerMode::Legacy)
            .with_max_security_level(crate::test_common::localhost_max_security_level())
            .with_google_realtime_database_config("123", "456")
            .build(EmptyKernel::default())
            .is_err());
    }

    #[rstest]
    #[tokio::test]
    #[timeout(std::time::Duration::from_secs(60))]
    #[allow(clippy::let_underscore_must_use)]
    async fn test_options(
        #[values(ServerMode::P2P(NativeP2PConfig::self_signed()), ServerMode::OrderedReliableSecure(NativeSecureConfig::self_signed().unwrap())
        )]
        underlying_protocol: ServerMode<NativeIO>,
        #[values(NodeType::Peer, NodeType::Server(std::net::SocketAddr::from_str("127.0.0.1:9999").unwrap()
        ))]
        node_type: NodeType,
        #[values(KernelExecutorSettings::default(), KernelExecutorSettings::default().with_max_concurrency(2)
        )]
        kernel_settings: KernelExecutorSettings,
        #[values(BackendType::InMemory, BackendType::new("file:/hello_world/path/").unwrap())]
        backend_type: BackendType,
    ) {
        let mut builder = DefaultNodeBuilder::default();
        let _ = builder.with_link_manager(crate::prelude::LinkManagerMode::Legacy);
        let _ = builder
            .with_underlying_protocol(underlying_protocol.clone())
            .with_backend(backend_type.clone())
            .with_node_type(node_type)
            .with_kernel_executor_settings(kernel_settings.clone())
            .with_insecure_skip_cert_verification()
            .with_stun_servers(crate::test_common::LOCALHOST_STUN_SERVERS)
            .with_direct_path(crate::prelude::DirectPathPolicy::CONSERVATIVE)
            .with_max_security_level(crate::test_common::localhost_max_security_level())
            .with_native_certs()
            .await
            .unwrap();

        if node_type.is_server() {
            let _ = builder
                .with_path_policy(crate::test_common::localhost_path_policy())
                .with_server_limits(crate::test_common::localhost_server_limits())
                .with_server_keep_alive(crate::test_common::localhost_keep_alive());
        }
        assert!(builder.underlying_protocol.is_some());
        assert_eq!(backend_type, builder.backend_type.clone().unwrap());
        assert_eq!(node_type, builder.hypernode_type.unwrap());
        assert_eq!(
            kernel_settings,
            builder.kernel_executor_settings.clone().unwrap()
        );

        drop(builder.build(EmptyKernel::default()).unwrap());
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
#[path = "node_builder_stun_tests.rs"]
mod stun_tests;

#[cfg(all(test, not(target_family = "wasm")))]
#[path = "node_builder_link_manager_tests.rs"]
mod link_manager_tests;

#[path = "node_builder_direct_path.rs"]
mod direct_path;
#[path = "node_builder_path_policy.rs"]
mod path_policy;
use direct_path::required_direct_path;
#[path = "node_builder_server_limits.rs"]
mod server_limits;
use path_policy::{check_path_policy, server_settings};
use server_limits::{check_server_limits, with_limits};
#[path = "node_builder_keep_alive.rs"]
mod keep_alive;
use keep_alive::{check_server_keep_alive, with_keep_alive};

#[path = "node_builder_kex_identity.rs"]
mod kex_identity;
#[path = "node_builder_level_cap.rs"]
mod level_cap;
#[path = "node_builder_revfs.rs"]
mod revfs;
#[path = "node_builder_transient.rs"]
mod transient;
#[path = "node_builder_web_endpoint.rs"]
mod web_endpoint;
#[path = "node_builder_webtransport.rs"]
mod webtransport;
use level_cap::required_max_security_level;
use transient::{check_transient_accounts, with_transient_accounts};
#[path = "node_builder_link_mode.rs"]
mod link_mode;
use link_mode::required_link_mode;
