#![doc(html_logo_url = "avarok.png", html_favicon_url = "favicon.png")]
//! Software development kit for creating high performance, extremely-secure, and post-quantum network applications. Supports p2p (NAT traversal + WebRTC) and standard client/server architectures for
//! messaging and streaming. The underlying asynchronous runtime is [Tokio](https://tokio.rs).
//!
//! The Network protocol, SDK, and user libraries use 100% safe rust
//!
//! All peer-discovery and NAT traversal are built-in to the protocol, with the central server acting as a broker and authenticator. The central server is used for TURN-like routing when direct p2p NAT traversal fails between two nodes.
//!
//! Authentication to a central node is required before making peer-to-peer connections. There is both device-dependent auth as well as credentialed authentication backed by the argon2id hashing algorithm.
//!
//! Client/Peer information is by default synchronized to the local filesystem. If the *redis* and/or *sql* feature is enabled, a redis or SQL (MySQL, PostgreSQL, SQLite) server or cluster can be used instead.
//!
//! When messaging is used, perfect forward secrecy (PFS) is an optional mode on a per-session basis. Best-effort mode (BEM) is also available if the security of PFS is not needed, and instead, high throughput
//! in messaging is required.
//!
//! Client-to-server connections can use TCP, TLS (default), or QUIC protocols for the underlying communication. Cryptographers recommend the use of hybrid protocols, and as such, TLS is the default to
//! ensure implementations of post-quantum networks are at least as secure as traditional methods. Valid certificates can be specified when constructing the application, otherwise, self-signed certificates are used for the underlying protocol.
//!
//! Peer-to-peer connections only use QUIC. In order to establish a direct peer-to-peer connection, UDP NAT-traversal is required, and as such, the use of QUIC complements this requirement since QUIC uses UDP for ordered, reliable transport.
//!
//! Streaming is also available in this crate. When the use of webrtc is desired for an application, the *webrtc* feature can be enabled to allow interoperability between the [`UdpChannel`] and the [WebRTC.rs](https://webrtc.rs) ecosystem.
//!
//! # Feature Flags
//! - `multi-threaded` (default): Uses a multi-threaded (Send) executor for the inner protocol. Opt out with `default-features = false, features = ["std", "filesystem"]` for a single-threaded node
//! - `redis`: Enables the use of Redis for the backend
//! - `sql`: Enables the use of sql for the backend
//! - `webrtc`: enables *limited* interoperability with webrtc via the [`UdpChannel`] (see: `UdpChannel::into_webrtc_compat`, available with the feature enabled)
//! - `security-key`: security keys for post-quantum sign-in, over USB natively and through WebAuthn in a browser (see [`sign_in`])
//!
//!
//! # Post-quantum key encapsulation mechanisms
//! The user may also select a KEM family before a session to either a central server or peer begins (see: [SessionSecuritySettingsBuilder](crate::prelude::SessionSecuritySettingsBuilder)). Each KEM has variants that alter the degree of security
//! - Kyber (default)
//! - NTRU (Sntrup761)
//!
//! # Encryption Algorithms
//! The user may also select a symmetric encryption algorithm before a session starts (see: [SessionSecuritySettingsBuilder](crate::prelude::SessionSecuritySettingsBuilder))
//!
//! - AES-256-GCM
//! - Chacha20Poly-1305
//! - Ascon-80pq
//! - Kyber Hybrid Encryption (see below for explanation)
//!
//! Whereas AES-GCM and ChaCha are only quantum resistant (as opposed to post-quantum), a novel method of encryption may be used that
//! combines the post-quantum asymmetric encryption algorithm Kyber coupled with AES. When Kyber Hybrid Encryption is used, several modifications to the protocol outlined in the whitepaper
//! is applied. The first modification is the use of Falcon-1024 to sign each message to ensure non-repudiation. The second modification is more complex. Ciphertext is first encrypted by AES-GCM, then, randomly shifted using modular arithmetic
//! in 32-byte blocks using a 32-byte long quasi one-time pad (OTP). The OTP is unique for each ciphertext, and, is appended at the end of the ciphertext in encrypted form (using Kyber1024 encryption). Even if the attacker uses Grover's algorithm to
//! discover the AES key, the attacker would also have to break the lattice-based Kyber cryptography in order to properly order
//! the ciphertext before using the AES key. Since every 32 bytes of input into the Kyber encryption scheme produces over a 1KB output ciphertext, and, each quasi-OTP is 32 bytes long,
//! the size of each packet is increased at a minimum constant value, helping keep packet sizes minimal and security very high.
//!
//! # Network Architecture
#![cfg_attr(
    feature = "doc-images",
    doc = ::embed_doc_image::embed_image!(
    "network_direct_p2p",
    "../resources/network_direct_p2p.png"
    )
)]
//! ![Network Architecture w/ direct P2P][network_direct_p2p]
//! Each network has a central node that peers may connect to. This central node helps facilitate P2P connections, and, can itself serve
//! as a peer on a network if the program implementation on the central server so chooses.
//!
//! The peers Alice and Bob can only connect to each other after they use the central server to **register** to each other. Once registered, the two peers
//! may begin attempting connecting to each other via NAT traversal. Each peer begins NAT traversal by attempting to determine what type of NAT
//! they're each behind by communicating to 3 different STUN servers to find a predictable pattern in their internal/external socket mappings.
//! If at least one has a predictable pattern, a direct P2P connection bypassing the central server may be facilitated.
//!
//! If, however, both Alice and Bob do not have predictable internal/external socket mappings (e.g., both are behind symmetric NATs), then, both will use
//! their central server to relay their packets to each other using endpoint-to-endpoint encryption, preventing the central server from
//! decrypting the packets.
//!
//! Applications never wait for NAT traversal: a peer connection is delivered, and usable, as soon as the keys are exchanged, with its
//! traffic on the central server's relay. Hole punching runs in the background, and when a direct path is established the channel
//! upgrades in place (and falls back to the relay if that path is later lost), with every message delivered once and in order across
//! the switch. `PeerChannel::ensure_direct` waits for the direct path when an application needs one (e.g. for UDP), and
//! `PeerChannel::path_changes` reports each change.
//!
#![cfg_attr(
    feature = "doc-images",
    doc = ::embed_doc_image::embed_image!(
    "network_relay_p2p",
    "../resources/network_relay_p2p.png"
    )
)]
//! ![Network Architecture w/ relay P2P][network_relay_p2p]
//!
//!
//! # Executor Architecture: The [`NetKernel`]
#![cfg_attr(
    feature = "doc-images",
    doc = ::embed_doc_image::embed_image!(
        "proto_kernel_iface",
        "../resources/proto_kernel_iface.png"
    )
)]
//! ![Protocol/Executor/NetKernel Architecture][proto_kernel_iface]
//! Any node in the network may act as **both** a server and a client/peer (except for when [`NodeType::Peer`] or the default node type is specified). Since multiple parallel connections may exist, handling events is necessary. When the lower-level protocol produces events,
//! they are sent to the [`NetKernel`]. The [`NetKernel`] is where your application logic must be written.
//!
//! ## Initialization Stage: The [`KernelExecutor`] and the [`NodeRemote`]
//! When the node is built and awaited (as seen in the examples below), the node creates a [`NodeRemote`] which is used to communicate between the [`NetKernel`] and the lower level networking protocol. Then, the [`KernelExecutor`] passes the remote to [`NetKernel::load_remote`] (which uses a mutable reference to
//! the kernel itself to allow mutation of the inner data, effectively ensuring that the remote may be stored without need of atomics, as well as any other config). Thereafter, the [`KernelExecutor`] calls [`NetKernel::on_start`] (uses an ``&self`` reference) where any first asynchronous calls using the remote itself may be made.
//!
//! ## Passive Stage
//! As the protocol generates events, the developer may choose to add program logic to react to the events. When an event is sent from the protocol to the [`KernelExecutor`], the [`KernelExecutor`] executes [`NetKernel::on_node_event_received`], passing the new event. Importantly,
//! every call to [`NetKernel::on_node_event_received`] is executed *concurrently* (**not** to be confused with *parallel*), allowing the developer to react to each event separately without having to await completion before handling the next event. If an error is returned from [`NetKernel::on_node_event_received`], then the [`KernelExecutor`] will attempt
//! a graceful shutdown of the protocol and any running sessions. Errors returned from [`NetKernel::on_node_event_received`] are propagated to the initial awaited call site on the node.
//!
//! Important note: Since [`NetKernel::on_node_event_received`] takes self by reference and is executed concurrently, [`NetKernel`] requires that ``Self: Sync`` since by definition, if ``&T: Send``, then ``T: Sync``
//!
//! ## Shutdown stage
//! Whether through an error, or, a call to [`NodeRemote::shutdown`], the [`KernelExecutor`] will call [`NetKernel::on_stop`] (which is passed an &mut). During and after the execution of [`NetKernel::on_stop`], no more calls to [`NetKernel::on_node_event_received`] will occur. Any errors returned from [`NetKernel::on_stop`] will be propagated
//! to the initial awaited call site on the node. Execution is complete, returning the initial kernel on success
//!
//! # Examples
//!
//! ## Server
//! When building either a client/peer or server node, a [`NetKernel`] is expected. In the case below, an EmptyKernel is used that does no additional processing of inbound connections:
//! ```
//! use citadel_sdk::prelude::*;
//! use citadel_sdk::prefabs::server::empty::EmptyKernel;
//! # fn every_path_in_order() -> PathPolicy {
//! #     let rules = PathKind::ALL.into_iter().map(|kind| PathRule { kind, enabled: true,
//! #         attempt_timeout: std::time::Duration::from_secs(30), cost_weight: 1,
//! #         classes: PathClasses::ALL }).collect();
//! #     PathPolicy::new(rules, PathClasses::NONE).unwrap()
//! # }
//! # fn limits() -> ServerLimits {
//! #     let n = |n: usize| std::num::NonZeroUsize::new(n).unwrap();
//! #     ServerLimits { provisional_per_ip: n(32), provisional_total: n(1024),
//! #         legacy_registration: LegacyRegistration::Accepted { concurrent_hashes: n(4) },
//! #         outbound_queued_per_stream: n(256 << 20), outbound_queued_total: n(1 << 30) }
//! # }
//!
//! // this server will listen on 127.0.0.1:25021. STUN servers are required configuration for
//! // every node: there is no built-in list. A server also requires a path policy: which network
//! // paths its peers may use, in which order (see `PathPolicy`), and its limits (see
//! // `ServerLimits`). How soon it gives up on a silent client is `KeepAlivePolicy::DEFAULT_SERVER`
//! // unless `with_server_keep_alive` says otherwise. When calling 'build', a NetKernel is
//! // specified
//! let server = DefaultNodeBuilder::default()
//! .with_link_manager(LinkManagerMode::Legacy)
//! .with_node_type(NodeType::server("127.0.0.1:25021")?)
//! .with_stun_servers(["stun1.example.com:3478", "stun2.example.com:3478", "stun3.example.com:3478"]).with_direct_path(citadel_sdk::prelude::PRODUCTION_DIRECT_PATH_POLICY)
//! .with_max_security_level(MaxSecurityLevel::new(SecurityLevel::Extreme).unwrap())
//! .with_path_policy(every_path_in_order())
//! .with_server_limits(limits())
//! .build(EmptyKernel::default())?;
//!
//! // await the server to execute
//! # async move {
//! let result = server.await;
//! # };
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! ## Client/Peer
//! This client will connect to the server above. It will first register (if the account is not yet registered), and thereafter, connect to the server, calling the provided future to handle the received channel
//! ```
//! use citadel_sdk::prefabs::client::single_connection::SingleClientServerConnectionKernel;
//! use futures::StreamExt;
//! use citadel_sdk::prelude::*;
//!
//! let server_connection_settings = DefaultServerConnectionSettingsBuilder::credentialed_registration("127.0.0.1:25021", "john.doe", "John Doe", "password", CertVerification::Required).build()?;
//!
//! let client_kernel = SingleClientServerConnectionKernel::new(server_connection_settings, |conn| async move {
//!     // handle program logic here
//!     let (sink, mut stream) = conn.split();
//!     while let Some(message) = stream.next().await {
//!         // message received in the form of a SecBuffer (memory-protected)
//!     }
//!
//!     Ok(())
//! });
//!
//! let client = DefaultNodeBuilder::default()
//!     .with_link_manager(LinkManagerMode::Legacy)
//!     .with_stun_servers(["stun1.example.com:3478", "stun2.example.com:3478", "stun3.example.com:3478"]).with_direct_path(citadel_sdk::prelude::PRODUCTION_DIRECT_PATH_POLICY)
//!     .with_max_security_level(MaxSecurityLevel::new(SecurityLevel::Extreme).unwrap())
//!     .build(client_kernel)?;
//! # async move {
//! let result = client.await;
//! # };
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! ## Remote Encrypted Virtual Filesystem (RE-VFS)
//! The RE-VFS allows clients, servers, and peers to treat each other as remote endpoints for encrypted file storage.
//! Since encrypting data locally using a symmetric key poses a vulnerability if the local node is compromised, The
//! Citadel Protocol solves this issue by sealing each group of the object on the device, under a key derived from the account's
//! own seed ([`prelude::RevfsKey::derive`]), then sending the sealed contents to the adjacent endpoint. The storing endpoint never
//! holds the key, so the key and the contents are kept separate, forcing the hacker to compromise both endpoints. The node takes
//! its keys from the application (`NodeBuilder::with_revfs_key_source`); a node given none refuses every RE-VFS push.
//!
//! In order to use the RE-VFS, both endpoints must use the Filesystem backend. Second, the endpoint serving as a storage point
//! must accept the inbound file transfer requests, otherwise, the transfer will fail. The example below for the receiving endpoint
//! shows how to auto-accept inbound file transfer requests
//!
//! # Examples
//!
//! ## Receiving endpoint
//! ```
//! use citadel_sdk::prelude::*;
//! use citadel_sdk::prefabs::server::accept_file_transfer_kernel::AcceptFileTransferKernel;
//! # fn every_path_in_order() -> PathPolicy {
//! #     let rules = PathKind::ALL.into_iter().map(|kind| PathRule { kind, enabled: true,
//! #         attempt_timeout: std::time::Duration::from_secs(30), cost_weight: 1,
//! #         classes: PathClasses::ALL }).collect();
//! #     PathPolicy::new(rules, PathClasses::NONE).unwrap()
//! # }
//! # fn limits() -> ServerLimits {
//! #     let n = |n: usize| std::num::NonZeroUsize::new(n).unwrap();
//! #     ServerLimits { provisional_per_ip: n(32), provisional_total: n(1024),
//! #         legacy_registration: LegacyRegistration::Accepted { concurrent_hashes: n(4) },
//! #         outbound_queued_per_stream: n(256 << 20), outbound_queued_total: n(1 << 30) }
//! # }
//!
//! // this server will listen on 127.0.0.1:25021, and will use the built-in defaults with a kernel
//! // that auto-accepts inbound file transfer requests
//! let server = DefaultNodeBuilder::default()
//! .with_link_manager(LinkManagerMode::Legacy)
//! .with_node_type(NodeType::server("127.0.0.1:25021")?)
//! .with_stun_servers(["stun1.example.com:3478", "stun2.example.com:3478", "stun3.example.com:3478"]).with_direct_path(citadel_sdk::prelude::PRODUCTION_DIRECT_PATH_POLICY)
//! .with_max_security_level(MaxSecurityLevel::new(SecurityLevel::Extreme).unwrap())
//! .with_path_policy(every_path_in_order())
//! .with_server_limits(limits())
//! .build(AcceptFileTransferKernel::default())?;
//!
//! // await the server to execute
//! # async move {
//!     let result = server.await;
//! # };
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! ## Sending endpoint
//! ```
//! use citadel_sdk::prefabs::client::single_connection::SingleClientServerConnectionKernel;
//! use futures::StreamExt;
//! use citadel_sdk::prelude::*;
//!
//! let server_connection_settings = DefaultServerConnectionSettingsBuilder::credentialed_registration("127.0.0.1:25021", "john.doe", "John Doe", "password", CertVerification::Required).build()?;
//!
//! let client_kernel = SingleClientServerConnectionKernel::new(server_connection_settings, |conn| async move {
//!     let virtual_path = "/home/virtual_user/output.pdf";
//!     // write the contents with reinforced security.
//!     citadel_sdk::fs::write_with_security_level(&conn.remote, "../path/to/input.pdf", SecurityLevel::Reinforced, virtual_path).await?;
//!     // read the contents. Reading downloads the file to a local path
//!     let stored_local_path = citadel_sdk::fs::read(&conn.remote, virtual_path).await?;
//!  
//!     Ok(())
//! });
//!
//! // The account's seed, kept by the application (its recovery or identity seed); never generated by the node
//! let seed = [0u8; 32];
//! let client = DefaultNodeBuilder::default()
//!     .with_link_manager(LinkManagerMode::Legacy)
//!     .with_stun_servers(["stun1.example.com:3478", "stun2.example.com:3478", "stun3.example.com:3478"]).with_direct_path(citadel_sdk::prelude::PRODUCTION_DIRECT_PATH_POLICY)
//!     .with_max_security_level(MaxSecurityLevel::new(SecurityLevel::Extreme).unwrap())
//!     .with_revfs_key_source(move |cid| RevfsKey::derive(&seed, "storage.example.com", cid).ok())
//!     .build(client_kernel)?;
//! # async move {
//!     let result = client.await;
//! # };
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! [`UdpChannel`]: crate::prelude::UdpChannel
//! [`NetKernel`]: crate::prelude::NetKernel
//! [`NetKernel::load_remote`]: crate::prelude::NetKernel::load_remote
//! [`NetKernel::on_start`]: crate::prelude::NetKernel::on_start
//! [`NetKernel::on_node_event_received`]: crate::prelude::NetKernel::on_node_event_received
//! [`NetKernel::on_stop`]: crate::prelude::NetKernel::on_stop
//! [`KernelExecutor`]: crate::prelude::KernelExecutor
//! [`NodeRemote`]: crate::prelude::NodeRemote
//! [`NodeRemote::shutdown`]: crate::prelude::NodeRemote::shutdown
//! [`NodeType`]: crate::prelude::NodeType
//! [`NodeType::Peer`]: crate::prelude::NodeType::Peer
//! [`PeerConnectionType`]: crate::prelude::PeerConnectionType
//! [`TargetLockedRemote`]: crate::prelude::TargetLockedRemote
//! [`PersistenceHandler`]: crate::prelude::PersistenceHandler
//! [`SecurityLevel`]: crate::prelude::SecurityLevel
//! [`ObjectSource`]: crate::prelude::ObjectSource
//! [`NetworkError`]: crate::prelude::NetworkError
#![forbid(unsafe_code)]
#![allow(rustdoc::invalid_html_tags)]
#![deny(
    clippy::cognitive_complexity,
    trivial_numeric_casts,
    unused_extern_crates,
    unused_import_braces,
    variant_size_differences,
    unused_features,
    unused_results
)]

/// Convenience import for building applications
pub mod prelude {
    pub use crate::backend_kv_store::BackendHandler;
    pub use crate::builder::node_builder::*;
    pub use crate::devices::DeviceManagementExt;
    pub use crate::enrol::{DeviceEnrolmentExt, EnrolSuccess};
    pub use crate::prefabs::client::peer_connection::PeerConnectionSetupAggregator;
    pub use crate::prefabs::client::PrefabFunctions;
    pub use crate::prefabs::client::{
        DefaultServerConnectionSettingsBuilder, ServerConnectionSettings,
    };
    pub use crate::prefabs::ClientServerRemote;
    pub use crate::recover::{AccountRecoveryExt, RecoverSuccess};
    pub use crate::remote_ext::remote_specialization::PeerRemote;
    pub use crate::remote_ext::user_ids::*;
    pub use crate::remote_ext::*;
    pub use crate::responses;
    pub use crate::sign_in::{SignInChanged, SignInManagementExt};
    #[cfg(feature = "security-key")]
    pub use citadel_proto::auth::SecurityKey;
    #[cfg(all(feature = "security-key", not(target_family = "wasm")))]
    pub use citadel_proto::auth::SecurityKeyPrompt;
    pub use citadel_proto::auth::{
        security_key_channel, SecurityKeyCeremony, SecurityKeyChallenge, SecurityKeyPrf,
        SecurityKeyPurpose, SecurityKeyRequest, SignInFactors,
    };
    pub use citadel_proto::prelude::*;
    pub use citadel_types::auth::{
        FactorId, FactorKind, SessionScope, SignInCredential, SignInManagementOp,
        SignInManagementOutcome, SignInPolicy,
    };
    pub use citadel_types::prelude::*;
    pub use citadel_user::auth::pq::admission::{
        challenge_of, AdmissionChallenge, AdmissionProvider,
    };
    pub use citadel_user::auth::pq::phrase::{RecoveryPhrase, RecoverySeed};
    pub use citadel_user::auth::pq::resume::{ResumeCredential, ResumePolicy};
    pub use citadel_user::auth::pq::throttle::ThrottlePolicy;
    /// Device certificates and revocation lists (`citadel_user::device_cert`).
    pub use citadel_user::device_cert;
    /// Approving a new device from one in use, by QR code (`citadel_user::device_pairing`).
    pub use citadel_user::device_pairing;
    pub use citadel_user::device_roster::DeviceSignIn;
}

/// Store data to the backend using this library
mod answer_wait;
pub mod backend_kv_store;
mod builder;
/// Convenience functions for interacting with the remote encrypted virtual filesystem (RE-VFS)
pub mod fs;
/// Extension implementations endowed upon the [NodeRemote](crate::prelude::NodeRemote)
mod group_create_wait;
/// Real-time audio/video transport bound to a connection (see [`citadel_media`])
pub mod media;
/// The prefabs module contains pre-built kernels for common use cases.
pub mod prefabs;

pub mod remote_ext;
/// For easy construction of replies to common message types
pub mod responses;

pub mod devices;
pub mod enrol;
/// Managing a post-quantum account's sign-in factors
pub mod recover;
mod resume;
mod server_probe;
pub mod sign_in;
#[doc(hidden)]
pub mod test_common;

/// Browser-to-browser serverless connections (WASM only).
#[cfg(target_family = "wasm")]
pub mod net;

#[macro_use]
pub(crate) mod macros;

pub use citadel_logging as logging;
/// Codec-agnostic media primitives used by [`media`]
pub use citadel_media;
/// The negotiation layer's pure core: settings, frames and the negotiator a connection's
/// [`NegotiationLane`](crate::prelude::NegotiationLane) carries.
pub use citadel_negotiation;
/// Convenience for SDK users
pub use citadel_proto::prelude::async_trait;
pub use citadel_types as types;
