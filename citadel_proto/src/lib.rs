//! # Citadel Protocol Core Implementation
//!
//! The `citadel_proto` crate provides the core implementation of the Citadel Protocol, a secure and
//! efficient networking protocol designed for peer-to-peer communication with post-quantum cryptographic
//! security guarantees.
//!
//! ## Key Features
//!
//! - **Post-Quantum Security**: Built with resistance against both classical and quantum attacks
//! - **Peer-to-Peer Communication**: Direct peer connections with NAT traversal capabilities
//! - **Session Management**: Robust session handling with automatic reconnection and state management
//! - **Secure File Transfer**: Built-in support for secure file transfers with configurable security levels
//! - **Group Communication**: Support for secure group messaging and broadcasts
//! - **UDP/TCP Support**: Flexible transport layer with support for both UDP and TCP connections
//! - **Zero-Copy Design**: Optimized for performance with minimal memory overhead
//! - **Async/Await Support**: Built on modern Rust async primitives
//! - **Cross-Platform**: Works on all major platforms including mobile
//!
//! ## Architecture
//!
//! The protocol is built around several key components:
//!
//! - **Kernel Layer**: Core event loop and task scheduling via [`kernel`] module
//! - **Protocol Layer**: Protocol implementation and packet handling in [`proto`] module
//! - **Session Management**: Connection lifecycle via [`CitadelSession`]
//! - **Security Layer**: Cryptographic operations and security settings
//! - **Network Layer**: Transport abstraction and connection management
//!
//! ## Module Organization
//!
//! - [`kernel`]: Core event loop and task scheduling
//! - [`proto`]: Protocol implementation and packet handling
//! - [`prelude`]: Common imports for working with the crate
//! - [`error`]: Error types and handling
//!
//! ## Security Considerations
//!
//! - All sensitive data is automatically zeroed when dropped
//! - The crate forbids unsafe code by default
//! - Implements defense-in-depth with multiple security layers
//! - Uses post-quantum cryptographic primitives
//! - Provides configurable security levels
//!
//! ## Performance
//!
//! The crate is designed for high performance with:
//! - Zero-copy packet handling where possible
//! - Efficient memory management
//! - Optimized async/await implementations
//! - Minimal allocations in hot paths
//!
//! ## Examples
//!
//! See the `examples/` directory in the repository for complete usage examples.
//! For quick start guides and tutorials, visit the official documentation.
//!
//! ## Feature Flags
//!
//! - `multi-threaded`: sessions run on a multi-threaded runtime (futures are `Send`). On by
//!   default in `citadel_sdk`; without it a node runs single-threaded (`spawn_local` in a
//!   `LocalSet`), as every wasm32 build does,
//!   with or without the feature.
//!
//! ## Version Compatibility
//!
//! This crate maintains semantic versioning and documents breaking changes
//! in the changelog. It is recommended to specify exact version requirements
//! in your `Cargo.toml`.
#![doc(html_no_source)]
// Native: forbid unsafe entirely. WASM: deny (allows targeted #[allow] for
// Send/Sync impls on single-threaded web_sys types — the standard WASM pattern).
#![cfg_attr(not(target_family = "wasm"), forbid(unsafe_code))]
#![cfg_attr(target_family = "wasm", deny(unsafe_code))]
#![deny(
    trivial_numeric_casts,
    unused_extern_crates,
    unused_import_braces,
    variant_size_differences,
    unused_features
)]
#![cfg_attr(not(target_family = "wasm"), deny(dead_code))]
#![cfg_attr(target_family = "wasm", warn(dead_code))]
#![allow(rustdoc::broken_intra_doc_links)]

use crate::error::NetworkError;
use crate::proto::session::UserMessage;
use citadel_crypt::messaging::{
    MessengerLayerOrderedMessage, RatchetManagerMessengerLayer, RatchetManagerMessengerLayerRx,
    RatchetManagerMessengerLayerTx,
};
use citadel_crypt::ratchets::ratchet_manager::DefaultRatchetManager;

#[cfg(any(not(feature = "multi-threaded"), target_arch = "wasm32"))]
pub const fn build_tag() -> &'static str {
    "Single-Threaded"
}

#[cfg(all(feature = "multi-threaded", not(target_arch = "wasm32")))]
pub const fn build_tag() -> &'static str {
    "Multi-Threaded"
}

// `multi-threaded` is a citadel_sdk default but inert on wasm32: every gate on it is
// `all(feature = "multi-threaded", not(target_arch = "wasm32"))`, so a browser build that takes the
// defaults runs single-threaded, as a browser node must.
#[cfg(any(not(feature = "multi-threaded"), target_arch = "wasm32"))]
#[macro_use]
pub mod macros {
    use either::Either;
    use std::future::Future;

    use crate::proto::session::CitadelSessionInner;

    pub type OwnedReadGuard<'a, T> = std::cell::Ref<'a, T>;
    pub type OwnedWriteGuard<'a, T> = std::cell::RefMut<'a, T>;

    pub type EitherOwnedGuard<'a, T> = Either<OwnedReadGuard<'a, T>, OwnedWriteGuard<'a, T>>;

    pub trait ContextRequirements: 'static {}
    impl<T: 'static> ContextRequirements for T {}

    pub trait LocalContextRequirements<'a>: 'a {}
    impl<'a, T: 'a> LocalContextRequirements<'a> for T {}

    pub trait SyncContextRequirements: 'static {}
    impl<T: 'static> SyncContextRequirements for T {}

    pub trait FutureRequirements: ContextRequirements + Future {}
    impl<T: ContextRequirements + Future> FutureRequirements for T {}

    pub type WeakBorrowType<T> = std::rc::Weak<std::cell::RefCell<T>>;
    pub type SessionBorrow<'a, R, T> = std::cell::RefMut<'a, CitadelSessionInner<R, T>>;

    pub struct WeakBorrow<T> {
        pub inner: std::rc::Weak<std::cell::RefCell<T>>,
    }

    impl<T> Clone for WeakBorrow<T> {
        fn clone(&self) -> Self {
            Self {
                inner: self.inner.clone(),
            }
        }
    }

    macro_rules! inner {
        ($item:expr) => {
            $item.inner.borrow()
        };
    }

    macro_rules! inner_mut {
        ($item:expr) => {
            $item.inner.borrow_mut()
        };
    }

    macro_rules! inner_state {
    ($item:expr) => {
        //$item.inner.try_read_for(std::time::Duration::from_millis(10)).expect("PANIC ON READ (TIMEOUT)")
        $item.inner.borrow()
    };
}

    macro_rules! inner_mut_state {
    ($item:expr) => {
        //$item.inner.try_write_for(std::time::Duration::from_millis(10)).expect("PANIC ON WRITE (TIMEOUT)")
        $item.inner.borrow_mut()
    };
}

    macro_rules! define_outer_struct_wrapper {
    // Version with generic parameters
    ($struct_name:ident, $inner:ident, <$($generic:ident $(: $bound:path)?),*>, <$($use_generic:ident),*>) => {
        #[derive(Clone)]
        pub struct $struct_name<$($generic $(: $bound)?),*> {
            pub inner: std::rc::Rc<std::cell::RefCell<$inner<$($use_generic),*>>>,
        }

        impl<$($generic $(: $bound)?),*> $struct_name<$($use_generic),*> {
            #[allow(dead_code)]
            pub fn as_weak(&self) -> crate::macros::WeakBorrow<$inner<$($use_generic),*>> {
                crate::macros::WeakBorrow {
                    inner: std::rc::Rc::downgrade(&self.inner),
                }
            }

            #[allow(dead_code)]
            pub fn upgrade_weak(
                this: &crate::macros::WeakBorrow<$inner<$($use_generic),*>>,
            ) -> Option<$struct_name<$($use_generic),*>> {
                this.inner.upgrade().map(|inner| Self { inner })
            }

            #[allow(dead_code)]
            pub fn strong_count(&self) -> usize {
                std::rc::Rc::strong_count(&self.inner)
            }

            #[allow(dead_code)]
            pub fn weak_count(&self) -> usize {
                std::rc::Rc::weak_count(&self.inner)
            }
        }

        impl<$($generic $(: $bound)?),*> From<$inner<$($use_generic),*>> for $struct_name<$($use_generic),*> {
            fn from(inner: $inner<$($use_generic),*>) -> Self {
                Self {
                    inner: create_inner!(inner),
                }
            }
        }
    };

    // Simple version without generic parameters
    ($struct_name:ident, $inner:ty) => {
        #[derive(Clone)]
        pub struct $struct_name {
            pub inner: std::rc::Rc<std::cell::RefCell<$inner>>,
        }

        impl $struct_name {
            #[allow(dead_code)]
            pub fn as_weak(&self) -> crate::macros::WeakBorrow<$inner> {
                crate::macros::WeakBorrow {
                    inner: std::rc::Rc::downgrade(&self.inner),
                }
            }

            #[allow(dead_code)]
            pub fn upgrade_weak(
                this: &crate::macros::WeakBorrow<$inner>,
            ) -> Option<$struct_name> {
                this.inner.upgrade().map(|inner| Self { inner })
            }

            #[allow(dead_code)]
            pub fn strong_count(&self) -> usize {
                std::rc::Rc::strong_count(&self.inner)
            }

            #[allow(dead_code)]
            pub fn weak_count(&self) -> usize {
                std::rc::Rc::weak_count(&self.inner)
            }
        }

        impl From<$inner> for $struct_name {
            fn from(inner: $inner) -> Self {
                Self {
                    inner: create_inner!(inner),
                }
            }
        }
    };
}

    macro_rules! create_inner {
        ($item:expr) => {
            std::rc::Rc::new(std::cell::RefCell::new($item))
        };
    }

    macro_rules! spawn {
        ($future:expr) => {
            crate::proto::misc::panic_future::ExplicitPanicFuture::new(
                citadel_io::tokio::task::spawn_local($future),
            )
        };
    }

    macro_rules! spawn_handle {
        ($future:expr) => {
            crate::proto::misc::panic_future::OwnedTask::new(citadel_io::tokio::task::spawn_local(
                $future,
            ))
        };
    }

    macro_rules! to_concurrent_processor {
        ($future:expr) => {
            return $future.await
        };
    }

    macro_rules! return_if_none {
        ($opt:expr) => {
            return_if_none!($opt, stringify!($opt))
        };

        ($opt:expr, $err:expr) => {
            match $opt {
                Some(val) => val,
                _ => {
                    log::warn!(target: "citadel", "[X-03] NoneError: {}", $err);
                    return Ok(PrimaryProcessorResult::Void);
                }
            }
        }
    }
}

#[cfg(all(feature = "multi-threaded", not(target_arch = "wasm32")))]
#[macro_use]
pub mod macros {
    use either::Either;
    use std::future::Future;

    use crate::proto::session::CitadelSessionInner;

    pub type OwnedReadGuard<'a, T> = citadel_io::RwLockReadGuard<'a, T>;
    pub type OwnedWriteGuard<'a, T> = citadel_io::RwLockWriteGuard<'a, T>;

    pub type EitherOwnedGuard<'a, T> = Either<OwnedReadGuard<'a, T>, OwnedWriteGuard<'a, T>>;

    pub trait ContextRequirements: Send + 'static {}
    impl<T: Send + 'static> ContextRequirements for T {}

    pub trait LocalContextRequirements<'a>: Send + 'a {}
    impl<'a, T: Send + 'a> LocalContextRequirements<'a> for T {}

    pub trait SyncContextRequirements: Send + Sync + 'static {}
    impl<T: Send + Sync + 'static> SyncContextRequirements for T {}

    pub trait FutureRequirements: ContextRequirements + Future {}
    impl<T: ContextRequirements + Future> FutureRequirements for T {}

    pub type WeakBorrowType<T> = std::sync::Weak<citadel_io::RwLock<T>>;
    pub type SessionBorrow<'a, R, T> = citadel_io::RwLockWriteGuard<'a, CitadelSessionInner<R, T>>;

    pub struct WeakBorrow<T> {
        pub inner: std::sync::Weak<citadel_io::RwLock<T>>,
    }

    impl<T> Clone for WeakBorrow<T> {
        fn clone(&self) -> Self {
            Self {
                inner: self.inner.clone(),
            }
        }
    }

    macro_rules! inner {
    ($item:expr) => {
        //$item.inner.try_read_for(std::time::Duration::from_millis(10)).expect("PANIC ON READ (TIMEOUT)")
        $item.inner.read()
    };
}

    macro_rules! inner_mut {
    ($item:expr) => {
        //$item.inner.try_write_for(std::time::Duration::from_millis(10)).expect("PANIC ON WRITE (TIMEOUT)")
        $item.inner.write()
    };
}

    // The `_state` macros are used exclusively on `*.state_container`. Under `lock-profiling` they
    // route through a timing helper that records the acquire-wait; otherwise they expand to the plain
    // guard. Both forms are a *single expression* so `&mut inner_mut_state!(..)` deref-coercion at the
    // call sites is preserved. Defined as a cfg pair (not an inner cfg block) for exactly that reason.
    #[cfg(not(feature = "lock-profiling"))]
    macro_rules! inner_state {
        ($item:expr) => {
            $item.inner.read()
        };
    }
    #[cfg(feature = "lock-profiling")]
    macro_rules! inner_state {
        ($item:expr) => {
            $crate::proto::misc::lock_profiling::timed_read(&$item.inner)
        };
    }

    #[cfg(not(feature = "lock-profiling"))]
    macro_rules! inner_mut_state {
        ($item:expr) => {
            $item.inner.write()
        };
    }
    #[cfg(feature = "lock-profiling")]
    macro_rules! inner_mut_state {
        ($item:expr) => {
            $crate::proto::misc::lock_profiling::timed_write(&$item.inner)
        };
    }

    macro_rules! define_outer_struct_wrapper {
    // Version with generic parameters
    ($struct_name:ident, $inner:ident, <$($generic:ident $(: $bound:path)?),*>, <$($use_generic:ident),*>) => {
        #[derive(Clone)]
        pub struct $struct_name<$($generic $(: $bound)?),*> {
            pub inner: std::sync::Arc<citadel_io::RwLock<$inner<$($use_generic),*>>>,
        }

        impl<$($generic $(: $bound)?),*> $struct_name<$($use_generic),*> {
            #[allow(dead_code)]
            pub fn as_weak(&self) -> crate::macros::WeakBorrow<$inner<$($use_generic),*>> {
                crate::macros::WeakBorrow {
                    inner: std::sync::Arc::downgrade(&self.inner),
                }
            }

            #[allow(dead_code)]
            pub fn upgrade_weak(
                this: &crate::macros::WeakBorrow<$inner<$($use_generic),*>>,
            ) -> Option<$struct_name<$($use_generic),*>> {
                this.inner.upgrade().map(|inner| Self { inner })
            }

            #[allow(dead_code)]
            pub fn strong_count(&self) -> usize {
                std::sync::Arc::strong_count(&self.inner)
            }

            #[allow(dead_code)]
            pub fn weak_count(&self) -> usize {
                std::sync::Arc::weak_count(&self.inner)
            }
        }

        impl<$($generic $(: $bound)?),*> From<$inner<$($use_generic),*>> for $struct_name<$($use_generic),*> {
            fn from(inner: $inner<$($use_generic),*>) -> Self {
                Self {
                    inner: create_inner!(inner),
                }
            }
        }
    };

    // Simple version without generic parameters
    ($struct_name:ident, $inner:ty) => {
        #[derive(Clone)]
        pub struct $struct_name {
            pub inner: std::sync::Arc<citadel_io::RwLock<$inner>>,
        }

        impl $struct_name {
            #[allow(dead_code)]
            pub fn as_weak(&self) -> crate::macros::WeakBorrow<$inner> {
                crate::macros::WeakBorrow {
                    inner: std::sync::Arc::downgrade(&self.inner),
                }
            }

            #[allow(dead_code)]
            pub fn upgrade_weak(
                this: &crate::macros::WeakBorrow<$inner>,
            ) -> Option<$struct_name> {
                this.inner.upgrade().map(|inner| Self { inner })
            }

            #[allow(dead_code)]
            pub fn strong_count(&self) -> usize {
                std::sync::Arc::strong_count(&self.inner)
            }

            #[allow(dead_code)]
            pub fn weak_count(&self) -> usize {
                std::sync::Arc::weak_count(&self.inner)
            }
        }

        impl From<$inner> for $struct_name {
            fn from(inner: $inner) -> Self {
                Self {
                    inner: create_inner!(inner),
                }
            }
        }
    };
}

    macro_rules! create_inner {
        ($item:expr) => {
            std::sync::Arc::new(citadel_io::RwLock::new($item))
        };
    }

    #[allow(unused_results)]
    macro_rules! spawn {
    ($future:expr) => {
        if citadel_io::tokio::runtime::Handle::try_current().is_ok() {
            std::mem::drop(crate::proto::misc::panic_future::ExplicitPanicFuture::new(citadel_io::tokio::task::spawn($future)));
        } else {
            log::warn!(target: "citadel", "Unable to spawn future: {:?}", stringify!($future));
        }
    };
}

    macro_rules! spawn_handle {
        ($future:expr) => {
            crate::proto::misc::panic_future::OwnedTask::new(citadel_io::tokio::task::spawn(
                $future,
            ))
        };
    }

    macro_rules! to_concurrent_processor {
        ($future:expr) => {
            return $future.await
        };
    }

    macro_rules! return_if_none {
        ($opt:expr) => {
            return_if_none!($opt, "NoneError Default")
        };

        ($opt:expr, $err:expr) => {
            match $opt {
                Some(val) => val,
                _ => {
                    log::warn!(target: "citadel", "NoneError in file {}:{}: {}", file!(), line!(), $err);
                    return Ok(PrimaryProcessorResult::Void);
                }
            }
        }
    }
}

#[cfg(not(target_family = "wasm"))]
pub mod re_imports {
    pub use bytes::BufMut;
    pub use futures::channel::mpsc::{unbounded, UnboundedReceiver, UnboundedSender};
    pub use futures::future::try_join3;

    #[cfg(not(target_family = "wasm"))]
    pub use crate::proto::misc::native_io::NativeClientConfig;
    #[cfg(not(target_family = "wasm"))]
    pub use crate::proto::misc::native_twin_ports::server_socket_pair;
    pub use citadel_io::tokio_stream::wrappers::UnboundedReceiverStream;
    pub use citadel_io::tokio_util::io::{SinkWriter, StreamReader};
    pub use citadel_pqcrypto::build_tag;
    pub use citadel_wire::exports::ClientConfig as RustlsClientConfig;
    pub use citadel_wire::quic::insecure;
    pub use citadel_wire::tls::{
        cert_vec_to_secure_client_config, create_rustls_client_config, load_native_certs_async,
    };
    #[cfg(not(target_family = "wasm"))]
    pub use citadel_wire::trust_store::{trust_store, LoadedRoots, RootSource};
}

pub mod prelude {
    pub use citadel_crypt::argon::argon_container::ArgonDefaultServerSettings;
    #[cfg(all(not(coverage), not(target_family = "wasm")))]
    pub use citadel_crypt::argon::autotuner::calculate_optimal_argon_params;
    pub use citadel_crypt::ratchets::mono::keys::FcmKeys;
    pub use citadel_crypt::ratchets::mono::MonoRatchet;
    pub use citadel_crypt::ratchets::stacked::StackedRatchet;
    pub use citadel_crypt::ratchets::Ratchet;
    pub use citadel_crypt::revfs_seal::{RevfsKey, RevfsKeySource, RevfsKeys};
    pub use citadel_types::crypto::AlgorithmsExt;
    pub use citadel_types::crypto::SecBuffer;
    pub use citadel_user::account_manager::AccountManager;
    pub use citadel_user::account_signing_key::AccountSigningKey;
    pub use citadel_user::auth::proposed_credentials::ProposedCredentials;
    pub use citadel_user::backend::host_sql::{
        HostSqlHandle, SqlHost, SqlRow, SqlStatement, SqlValue, StorageQuota,
    };
    pub use citadel_user::backend::BackendType;
    pub use citadel_user::external_services::{RtdbConfig, ServicesConfig, ServicesObject};
    pub use citadel_user::prelude::ConnectProtocol;
    pub use citadel_user::server_misc_settings::ServerMiscSettings;

    pub use crate::error::NetworkError;
    pub use crate::functional::*;
    pub use crate::kernel::RuntimeFuture;
    pub use crate::kernel::{
        kernel_executor::KernelExecutor, kernel_trait::NetKernel, KernelExecutorSettings,
    };

    // Unconditional exports available on all platforms
    pub use crate::proto::misc::server_endpoint_store::load as load_server_endpoint;
    pub use async_trait::async_trait;
    pub use citadel_io::webtransport::*;
    pub use citadel_io::{CertVerification, WebSocketEndpoint, WebTransportEndpoint};
    pub use citadel_wire::hypernode_type::NodeType;
    pub use citadel_wire::quic_rebind::{RebindFailure, RebindReport, Rebound};
    pub use citadel_wire::stun_servers::{StunServers, StunServersError, MIN_STUN_SERVERS};

    // Native-only prelude exports
    #[cfg(not(target_family = "wasm"))]
    #[doc(hidden)]
    pub use crate::proto::misc::net::GenericNetworkStream;
    #[cfg(not(target_family = "wasm"))]
    pub use {
        crate::proto::misc::native_config::{
            NativeOrderedReliableConfig, NativeP2PConfig, NativeSecureConfig, NativeServerModeExt,
            PresetTcpListener,
        },
        crate::proto::misc::native_io::{NativeClientConfig, NativeIO},
        crate::proto::misc::native_upgrade::{QuicRedirectSignal, TcpToQuicUpgrade},
        crate::proto::misc::web_edge::{BoundWebEdge, WebEdge},
    };

    // WASM-only prelude exports
    #[cfg(target_family = "wasm")]
    pub use crate::proto::misc::{
        serverless::{establish_serverless_connection, ServerlessConfig},
        signaling::SignalingService,
        signaling_firebase::{FirebaseSignaling, FirebaseSignalingConfig},
        wasm_io::*,
        wasm_rtc_host::*,
        wasm_rtc_page::PageRtcHost,
        wasm_stream::{WasmStream, WasmWebSocketStream},
        wasm_stream_wt::WasmWebTransportStream,
    };
    pub use crate::proto::peer::direct_probe::{DirectPathPolicy, PRODUCTION_DIRECT_PATH_POLICY};
    pub use crate::proto::peer::webrtc_path::transports::DirectTransports;

    pub use crate::proto::misc::platform_ops::{DefaultTransport, PlatformOps, TransferMetadata};

    pub use crate::proto::keep_alive_policy::KeepAlivePolicy;
    /// The RobustConnectionManager's protocol side: the node's link mode and its clock.
    pub use crate::proto::link;
    pub use crate::proto::link::reattach::heal_event::{HealFailure, HealStep, LinkHealEvent};
    pub use crate::proto::link::reattach::ReattachRefusal;
    pub use crate::proto::link::{
        AbortGuard, LinkManagerMode, ManagedLinks, ManagedLinksError, RuntimeClock,
        PRODUCTION_LINK_POLICY,
    };
    pub use crate::proto::misc::panic_future::ExplicitPanicFuture;
    #[doc(hidden)]
    pub use crate::proto::misc::safe_split_stream;
    pub use crate::proto::misc::session_security_settings::{
        default_session_security_settings, SessionSecuritySettingsBuilder,
        DEFAULT_SESSION_CRYPTO_PARAMS,
    };
    pub use crate::proto::node::CitadelNode;
    pub use crate::proto::outbound_sender::OutboundUdpSender;
    pub use crate::proto::packet_processor::peer::group_broadcast::GroupBroadcast;
    pub use crate::proto::peer::byte_stream::{
        PeerByteReadHalf, PeerByteStream, PeerByteWriteHalf, MAX_STREAM_CHUNK_LEN,
        RECOMMENDED_STREAM_CHUNK_LEN, SEND_CREDIT_BYTES,
    };
    pub use crate::proto::peer::channel::*;
    pub use crate::proto::peer::class_gates::ClassGates;
    pub use crate::proto::peer::group_channel::{
        GroupBroadcastPayload, GroupChannel, GroupChannelRecvHalf, GroupChannelSendHalf,
    };
    pub use crate::proto::peer::kex_auth::{
        transcript_message, KexAuth, P2pKexIdentities, P2pKexIdentity, PeerKexIdentity, PinUpdate,
        KEX_DEVICE_DOMAIN, KEX_TRANSCRIPT_DOMAIN,
    };
    pub use crate::proto::peer::kex_auth_device::device_transcript_message;
    pub use crate::proto::peer::kex_path::KexPath;
    /// The SDK adapters of the in-session negotiation layer (`citadel_negotiation`).
    pub use crate::proto::peer::negotiation;
    pub use crate::proto::peer::negotiation::lane::{LanePort, NegotiationLane, SettingLane};
    pub use crate::proto::peer::negotiation::reason::DisconnectReason;
    pub use crate::proto::peer::p2p_outcome::{
        PathAttemptOutcome, PathPlanKind, PathStage, PeerPathOutcome, StageFailure, StageOutcome,
    };
    pub use crate::proto::peer::p2p_path::{P2pPath, P2pPathCell, P2pPathStatus};
    pub use crate::proto::peer::p2p_rearm::PathControl;
    pub use crate::proto::peer::p2p_release::{PathHold, TURN_IDLE_RELEASE};
    pub use crate::proto::peer::peer_crypt::{IceCandidateData, WebRtcSignalingPayload};
    pub use crate::proto::peer::peer_layer::PeerResponse;
    pub use crate::proto::peer::peer_layer::{
        MailboxTransfer, PeerConnectionType, PeerSignal, PEER_MAILBOX_MAP,
    };
    pub use crate::proto::remote::Ticket;
    pub use crate::proto::server_probe::{ServerProbeOutcome, ServerProbeResult};
    pub use crate::proto::session_ledger::SessionFootprint;
    pub use crate::proto::session_repath::RepathResult;
    pub use crate::proto::state_container::VirtualTargetType;
    pub use crate::proto::traffic::{ByteCount, NodeTrafficSnapshot, PathBytesSnapshot};
    /// The oldest protocol version this build takes part with: a node on an older one is refused
    /// by name (`ErrorCode::ProtocolVersionUnsupported`) and must be updated.
    pub use crate::proto::version_gate::OLDEST_PEER_PROTOCOL_VERSION;
    pub use citadel_io::ServerMode;
    pub use citadel_link::{
        Backoff, FlapPolicy, HealPolicy, JournalPolicy, LinkPolicy, PolicyError,
    };
    pub use citadel_link::{CloseReason, ShutdownReason};
    pub use citadel_types::crypto::SecrecyMode;
    pub use citadel_types::proto::ClientConnectionType;
    pub use citadel_types::proto::ConnectMode;
    pub use citadel_types::proto::MessageGroupKey;
    pub use citadel_types::proto::{
        EffectivePlan, PathClass, PathClasses, PathKind, PathOffer, PathPolicy, PathPolicyError,
        PathRestrictions, PathRule, PlannedPath, MAX_ATTEMPT_TIMEOUT, MIN_ATTEMPT_TIMEOUT,
    };
    pub use citadel_user::backend::utils::{ObjectTransferHandler, ObjectTransferHandlerInner};
    pub use citadel_user::device_cert::{DeviceCertificate, DeviceId, RevocationList};
    pub use citadel_user::serialization::SyncIO;
    pub use citadel_wire::nat_class::{IpTranslationClass, NatClass, PortTranslationClass};
    pub use citadel_wire::udp_traversal::turn_relay::{
        all_turn_allocations_released, TurnPolicy, TurnRelayConfig, TurnServerCredential,
        TurnTransport, TurnUrl, TURN_RELEASE_TIMEOUT,
    };

    pub use crate::proto::node_request::*;
    pub use crate::proto::node_result::*;
    pub use crate::proto::remote::*;

    pub use crate::auth::AuthenticationRequest;
    pub use crate::proto::misc::primary_frame::MAX_PRIMARY_FRAME_LEN;
    #[doc(hidden)]
    pub use crate::proto::misc::{read_one_packet_as_framed, write_one_packet};
    pub use crate::proto::peer::group_backup::GROUP_BACKUP_MAP;
    pub use crate::proto::peer::group_mail::GROUP_MAILBOX_MAP;
    pub use crate::proto::server_limits::{GroupMailLimits, LegacyRegistration, ServerLimits};
    pub use crate::proto::session::ServerOnlySessionInitSettings;
    pub use crate::proto::session::TurnServerConfig;
    pub use citadel_crypt::scramble::streaming_crypt_scrambler::ObjectSource;
    pub use citadel_types::crypto::EncryptionAlgorithm;
    pub use citadel_types::crypto::KemAlgorithm;
    pub use citadel_types::crypto::SecurityLevel;
    pub use citadel_types::crypto::SigAlgorithm;
    pub use citadel_types::proto::GroupType;
    pub use citadel_types::proto::MemberState;
    pub use citadel_types::proto::MessageGroupOptions;
    pub use citadel_types::proto::ObjectTransferOrientation;
    pub use citadel_types::proto::ObjectTransferStatus;
    pub use citadel_types::proto::SessionSecuritySettings;
    pub use citadel_types::proto::TransferType;
    pub use citadel_types::proto::UdpMode;
    pub use citadel_types::proto::VirtualObjectMetadata;
    pub use citadel_types::proto::{
        GroupDelivery, GroupLogLimits, GroupMessageId, GroupMessageLimits, GroupMessageLimitsError,
        GroupMessageRefusal, GroupOrderBroken, GroupOrderInfo, GroupPosition, GroupReplayRefusal,
        NotDelivered, NotRelayed,
    };
    pub use citadel_types::user::UserIdentifier;
    pub use citadel_user::backend::PersistenceHandler;
    pub use citadel_user::misc::{prepare_virtual_path, validate_virtual_path, CNACMetadata};
    pub use netbeam::sync::tracked_callback_channel::*;
}

pub mod auth;
/// Contains the constants used by this crate
pub mod constants;
/// The default error type for this crate
mod error;
/// Functional extras
mod functional;
/// For handling differential function input types between single/multi-threaded modes
mod inner_arg;
/// Contains the streams for creating connections
pub mod kernel;
/// The primary module of this crate
mod proto;

/// Public fuzz entry points (opt-in `fuzzing` feature). Thin wrappers over internal parse/validate
/// functions for the out-of-tree AFL harness; `proto` itself is private.
#[cfg(feature = "fuzzing")]
pub mod fuzz_targets;

/// Test-only hooks that hold a node at a protocol race (opt-in `localhost-testing` feature).
#[cfg(feature = "localhost-testing")]
pub mod test_hooks;

/// StateContainer lock-contention counters (opt-in `lock-profiling` feature). Re-exported at the
/// crate root so benches/diagnostics can read them; `proto` itself is private.
#[cfg(feature = "lock-profiling")]
pub use proto::misc::lock_profiling;

pub(crate) type ProtocolRatchetManager<R> =
    DefaultRatchetManager<NetworkError, R, MessengerLayerOrderedMessage<UserMessage>>;
pub type ProtocolMessengerTx<R> = RatchetManagerMessengerLayerTx<NetworkError, R, UserMessage>;
pub type ProtocolMessengerRx<R> = RatchetManagerMessengerLayerRx<NetworkError, R, UserMessage>;
pub type ProtocolMessenger<R> = RatchetManagerMessengerLayer<NetworkError, R, UserMessage>;
