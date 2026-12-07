//! Kernel Executor Implementation
//!
//! This module provides the runtime execution environment for the Citadel Protocol kernel.
//! It manages concurrent operations, handles protocol message routing, and coordinates
//! between different components of the system.
//!
//! # Features
//!
//! - Asynchronous task execution
//! - Configurable concurrency limits
//! - Message routing and dispatch
//! - Resource cleanup management
//! - Session state tracking
//! - Protocol type handling
//!
//! # Usage Example
//!
//! ```rust
//! use citadel_proto::kernel::KernelExecutorSettings;
//!
//! // Configure execution settings
//! let settings = KernelExecutorSettings::default()
//!     .with_max_concurrency(Some(10));
//! ```
//!
//! # Important Notes
//!
//! - Executor runs on Tokio runtime
//! - Handles both client and server operations
//! - Maintains thread safety through message passing
//! - Performs automatic resource cleanup
//! - Manages protocol version compatibility
//!
//! # Related Components
//!
//! - `kernel_trait.rs`: Core trait definitions
//! - `kernel_communicator.rs`: Message handling
//! - `mod.rs`: Module coordination
//! - `AccountManager`: User session management

use std::pin::Pin;

use crate::proto::misc::platform_ops::PlatformOps;
use citadel_crypt::ratchets::Ratchet;
use citadel_user::account_manager::AccountManager;
use futures::TryStreamExt;

use crate::error::NetworkError;
use crate::kernel::kernel_communicator::KernelAsyncCallbackHandler;
use crate::kernel::kernel_trait::NetKernel;
use crate::kernel::{
    KernelExecutorArguments, KernelExecutorSettings, RuntimeFuture, RuntimeHandle,
};
use crate::proto::node::CitadelNode;
use crate::proto::node_result::NodeResult;
use crate::proto::outbound_sender::{unbounded, UnboundedReceiver};
use crate::proto::packet_processor::includes::Duration;
use crate::proto::remote::NodeRemote;

/// Creates a [KernelExecutor]
pub struct KernelExecutor<K: NetKernel<R>, R: Ratchet> {
    server_remote: Option<NodeRemote<R>>,
    server_to_kernel_rx: Option<UnboundedReceiver<NodeResult<R>>>,
    shutdown_alerter_rx: Option<citadel_io::tokio::sync::oneshot::Receiver<()>>,
    callback_handler: Option<KernelAsyncCallbackHandler<R>>,
    context: Option<KernelContext>,
    account_manager: AccountManager<R, R>,
    kernel_executor_settings: KernelExecutorSettings,
    kernel: K,
}

#[cfg(not(feature = "multi-threaded"))]
pub type LocalSet = citadel_io::tokio::task::LocalSet;
#[cfg(feature = "multi-threaded")]
pub type LocalSet = ();

type KernelContext = (RuntimeHandle, Pin<Box<dyn RuntimeFuture>>, Option<LocalSet>);

impl<K: NetKernel<R>, R: Ratchet> KernelExecutor<K, R> {
    /// Creates a new [KernelExecutor]. Panics if the server cannot start
    /// - underlying_proto: The proto to use for client to server communications
    pub async fn new<T: PlatformOps>(
        args: KernelExecutorArguments<K, R, T>,
    ) -> Result<Self, NetworkError> {
        let KernelExecutorArguments::<K, R, T> {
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
        } = args;
        let (server_to_kernel_tx, server_to_kernel_rx) = unbounded();
        let (server_shutdown_alerter_tx, server_shutdown_alerter_rx) =
            citadel_io::tokio::sync::oneshot::channel();
        // After this gets called, the server starts running and we get a remote
        let (remote, future, localset_opt, callback_handler) = CitadelNode::<R, T>::init(
            hypernode_type,
            server_to_kernel_tx,
            account_manager.clone(),
            server_shutdown_alerter_tx,
            underlying_proto,
            client_config,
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
        )
        .await
        .map_err(NetworkError::from)?;

        Ok(Self {
            kernel_executor_settings,
            shutdown_alerter_rx: Some(server_shutdown_alerter_rx),
            callback_handler: Some(callback_handler),
            server_remote: Some(remote),
            server_to_kernel_rx: Some(server_to_kernel_rx),
            kernel,
            context: Some((rt, future, localset_opt)),
            account_manager,
        })
    }

    /// This function is expected to be asynchronously executed from the context of the tokio runtime
    pub async fn execute(mut self) -> Result<K, NetworkError> {
        let mut kernel = self.kernel;

        let server_to_kernel_rx = self.server_to_kernel_rx.take().unwrap();
        let server_remote = self.server_remote.take().unwrap();
        let kernel_executor_settings = self.kernel_executor_settings;
        let shutdown_alerter_rx = self.shutdown_alerter_rx.take().unwrap();
        let callback_handler = self.callback_handler.take().unwrap();

        let (_rt, citadel_server, _localset_opt) = self.context.take().unwrap();

        log::trace!(target: "citadel", "KernelExecutor::execute is now executing ...");

        let ret = {
            let kernel_future = Self::kernel_inner_loop(
                &mut kernel,
                server_to_kernel_rx,
                server_remote,
                shutdown_alerter_rx,
                callback_handler,
                kernel_executor_settings,
            );
            crate::proto::misc::threading::run_server_with_kernel(
                _rt,
                citadel_server,
                kernel_future,
                _localset_opt,
            )
            .await
        };

        log::trace!(target: "citadel", "KernelExecutor::execute has finished execution");
        ret.map(|_| kernel)
    }

    #[allow(unused_must_use)]
    async fn kernel_inner_loop(
        kernel: &mut K,
        mut server_to_kernel_rx: UnboundedReceiver<NodeResult<R>>,
        citadel_server_remote: NodeRemote<R>,
        shutdown: citadel_io::tokio::sync::oneshot::Receiver<()>,
        callback_handler: KernelAsyncCallbackHandler<R>,
        kernel_settings: KernelExecutorSettings,
    ) -> Result<(), NetworkError> {
        let citadel_server_remote = &citadel_server_remote;
        let callback_handler = &callback_handler;
        log::trace!(target: "citadel", "Kernel multithreaded environment executed ...");
        // Load the remote into the kernel
        kernel.load_remote(citadel_server_remote.clone())?;

        let (ref clean_stop_tx, mut clean_stop_rx) =
            citadel_io::tokio::sync::mpsc::channel::<()>(1);
        let kernel_ref = &*kernel;

        let init = async move { kernel_ref.on_start().await };

        let inbound_stream = async move {
            let reader = async_stream::try_stream! {
                while let Some(value) = server_to_kernel_rx.recv().await {
                    yield value;
                }
            };

            reader.try_for_each_concurrent(kernel_settings.max_concurrency, |message: NodeResult<R>| async move {
                log::trace!(target: "citadel", "[KernelExecutor] Received message {message:?}");
                match message {
                    NodeResult::Shutdown => {
                        log::trace!(target: "citadel", "Kernel received safe shutdown signal");
                        let _ = clean_stop_tx.send(()).await;
                        Ok(())
                    }

                    message => {
                        callback_handler.on_message_received(message, |message| async move {
                            if let Err(err) = kernel_ref.on_node_event_received(message).await {
                                log::error!(target: "citadel", "Kernel threw an error: {:?}. Will end", err);
                                // calling this will cause server_to_kernel_rx to receive a shutdown message
                                citadel_server_remote.clone().shutdown().await?;
                                Err(err)
                            } else {
                                Ok(())
                            }
                        }).await
                    }
                }
            }).await
        };

        let base_execution = futures::future::try_join(init, inbound_stream);

        let exec_res = citadel_io::tokio::select! {
            base_res = base_execution => base_res.map(|_| ()),
            _stopper = clean_stop_rx.recv() => Ok(())
        };

        log::trace!(target: "citadel", "Calling kernel on_stop, but first awaiting HdpServer for clean shutdown ...");
        citadel_io::time::timeout(Duration::from_millis(300), shutdown).await;
        log::trace!(target: "citadel", "KernelExecutor confirmed HdpServer has been shut down");
        let stop_res = kernel.on_stop().await;
        // give precedence to the execution res
        exec_res.and(stop_res.map(|_| ()))
    }

    pub fn account_manager(&self) -> &AccountManager<R, R> {
        &self.account_manager
    }
}
