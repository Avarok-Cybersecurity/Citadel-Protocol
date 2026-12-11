//! Network Node Implementation
//!
//! This module implements the core networking functionality for Citadel Protocol nodes.
//! It provides the foundation for both server and peer nodes, handling connection
//! establishment, protocol negotiation, and secure communication.
//!
//! # Features
//!
//! - **Flexible Transport**: Supports TCP, TLS, and QUIC protocols
//! - **NAT Traversal**: Implements hole punching for P2P connections
//! - **Session Management**: Handles multiple concurrent sessions
//! - **Security**: Post-quantum cryptography and pre-shared key authentication
//! - **Dual Mode**: Supports both client-server and peer-to-peer architectures
//!
//! # Important Notes
//!
//! - Server nodes require proper bind address configuration
//! - Client nodes automatically handle protocol negotiation
//! - Pre-shared keys are required for server authentication
//! - QUIC support requires valid TLS certificates
//!
//! # Related Components
//!
//! - `SessionManager`: Manages active network sessions
//! - `NodeRemote`: Provides remote control interface
//! - `KernelCommunicator`: Handles kernel message passing
//! - `NetworkListener`: Manages network socket listeners
//!

use crate::proto::misc::early_accept::{accept_during, EarlyAccepted};
use citadel_user::auth::pq::admission::AdmissionToken;
use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::Arc;

use crate::proto::link::{until_aborted, InFlightConnects};
use crate::proto::misc::local_rebind::LocalRebinder;
use crate::proto::misc::platform_ops::PlatformOps;
use crate::proto::node_request_device::NewDevice;
use citadel_crypt::ratchets::Ratchet;
use citadel_io::Mutex;
use citadel_io::{error, ErrorCode};
use citadel_types::crypto::SecurityLevel;
use citadel_user::account_manager::AccountManager;
use citadel_wire::hypernode_type::NodeType;
use citadel_wire::nat_identification::NatType;
use futures::StreamExt;
use netbeam::time_tracker::TimeTracker;

use crate::constants::MAX_OUTGOING_UNPROCESSED_REQUESTS;
use crate::error::NetworkError;
use crate::kernel::kernel_communicator::{
    KernelAsyncCallbackHandler, KernelAsyncCallbackHandlerInner,
};
use crate::kernel::kernel_executor::LocalSet;
use crate::kernel::RuntimeFuture;
use crate::prelude::ActiveSessions;
use crate::prelude::{DeleteObject, PullObject};
use crate::proto::node_request::{
    ConnectToHypernode, DeregisterFromHypernode, DisconnectFromHypernode, GroupBroadcastCommand,
    NodeRequest, PeerCommand, ReKey, RegisterToHypernode, SendObject,
};
use crate::proto::node_result::{InternalServerError, NodeResult, SessionList};
use crate::proto::outbound_sender::{BoundedReceiver, BoundedSender, UnboundedSender};
use crate::proto::packet_processor::includes::Duration;
use crate::proto::remote::{NodeRemote, Ticket};
use crate::proto::session::{HdpSessionInitMode, ServerOnlySessionInitSettings};
use crate::proto::session_manager::CitadelSessionManager;
use citadel_io::ServerMode;

pub type TlsDomain = Option<String>;

// The outermost abstraction for the networking layer. We use Rc to allow ensure single-threaded performance
// by default, but settings can be changed in crate::macros::*.
define_outer_struct_wrapper!(CitadelNode, CitadelNodeInner, <R: Ratchet, T: PlatformOps>, <R, T>);

/// Inner device for the [`CitadelNode`]
pub struct CitadelNodeInner<R: Ratchet, T: PlatformOps> {
    primary_socket: Option<citadel_io::Mutex<EarlyAccepted<T::Listener>>>,
    /// Server bind address (set during init for server nodes).
    bind_address: Option<T::Addr>,
    /// Key: cid (to account for multiple clients from the same node)
    session_manager: CitadelSessionManager<R, T>,
    to_kernel: UnboundedSender<NodeResult<R>>,
    local_node_type: NodeType,
    // Applies only to listeners, not outgoing connections
    underlying_proto: ServerMode<T>,
    nat_type: NatType,
    // for TLS params
    client_config: T::ClientConfig,
    // All connecting/registering clients must present this pre-shared password in order to register and connect
    // to the server. This is an additional security measure to prevent unauthorized connections.
    server_only_session_init_settings: Option<ServerOnlySessionInitSettings>,
}

impl<R: Ratchet, T: PlatformOps> CitadelNode<R, T> {
    /// Creates a new [`CitadelNode`]
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn init(
        local_node_type: NodeType,
        to_kernel: UnboundedSender<NodeResult<R>>,
        account_manager: AccountManager<R, R>,
        shutdown: citadel_io::tokio::sync::oneshot::Sender<()>,
        underlying_proto: ServerMode<T>,
        client_config: Option<T::ClientConfig>,
        stun_servers: citadel_wire::stun_servers::StunServers,
        turn_servers: Option<Vec<crate::proto::session::TurnServerConfig>>,
        direct_path: crate::proto::peer::direct_probe::DirectPathPolicy,
        max_security_level: citadel_types::crypto::MaxSecurityLevel,
        revfs_keys: Option<citadel_crypt::revfs_seal::RevfsKeys>,
        p2p_kex_identity: Option<crate::proto::peer::kex_auth::P2pKexIdentities>,
        server_only_session_init_settings: Option<ServerOnlySessionInitSettings>,
        websocket_listener: Option<citadel_io::WebSocketListen>,
        webtransport: citadel_io::WebTransportSetup,
        pre_built_listener: Option<T::Listener>,
        link_mode: crate::proto::link::LinkManagerMode,
        direct_transports: crate::proto::peer::webrtc_path::transports::DirectTransports,
    ) -> io::Result<(
        NodeRemote<R>,
        Pin<Box<dyn RuntimeFuture>>,
        Option<LocalSet>,
        KernelAsyncCallbackHandler<R>,
    )> {
        let (primary_socket, bind_addr) = match local_node_type {
            NodeType::Server(bind_addr) => {
                if let Some(listener) = pre_built_listener {
                    // Serverless mode: use injected listener.
                    let addr = T::from_socket_addr(bind_addr);
                    (Some(listener), Some(addr))
                } else {
                    // Normal mode: bind to address.
                    let (listener, addr) =
                        T::bind(underlying_proto.clone(), T::from_socket_addr(bind_addr)).await?;
                    let listener = T::bind_with_websocket(listener, websocket_listener).await?;
                    let listener =
                        T::bind_with_webtransport(listener, webtransport.listener).await?;
                    (Some(listener), Some(addr))
                }
            }

            NodeType::Peer => (None, None),
        };

        if let Some(local_bind_addr) = &bind_addr {
            log::info!(target: "citadel", "Citadel server established on {local_bind_addr:?}");
        } else {
            log::info!(target: "citadel", "Citadel client established")
        }

        let webtransport_routes = webtransport.routes;
        let startup = async {
            let client_config = match client_config {
                Some(config) => config,
                None => T::default_client_config().await?,
            };
            let client_config = match webtransport_routes {
                Some(routes) => T::with_webtransport_routes(client_config, routes)?,
                None => client_config,
            };
            let nat_type = T::identify_nat_type(stun_servers.clone()).await?;
            Ok::<_, io::Error>((client_config, nat_type))
        };
        // The node's own set, so the handshakes the listener spawns meanwhile carry on in it.
        let localset_opt = crate::proto::misc::threading::create_localset();
        let (startup, primary_socket) = match primary_socket {
            Some(listener) => {
                let (startup, listener) = crate::proto::misc::threading::run_in_localset(
                    localset_opt.as_ref(),
                    accept_during(listener, startup),
                )
                .await;
                (startup, Some(citadel_io::Mutex::new(listener)))
            }
            None => (startup.await, None),
        };
        let (client_config, nat_type) = startup?;

        let time_tracker = TimeTracker::new();
        let server_load = server_only_session_init_settings
            .as_ref()
            .and_then(|settings| {
                let limits = settings.limits.clone()?;
                Some(crate::proto::server_limits::ServerLoad::new(
                    limits,
                    settings.group_mail,
                    settings.group_log,
                ))
            });
        let session_manager = CitadelSessionManager::new(
            link_mode,
            direct_transports,
            local_node_type,
            to_kernel.clone(),
            account_manager.clone(),
            time_tracker,
            client_config.clone(),
            stun_servers.clone(),
            turn_servers,
            direct_path,
            max_security_level,
            revfs_keys,
            p2p_kex_identity,
            server_load,
        );

        log::info!(target: "citadel", "Links: {:?}", session_manager.link_mode());

        let inner = CitadelNodeInner {
            underlying_proto,
            local_node_type,
            primary_socket,
            bind_address: bind_addr,
            to_kernel,
            session_manager,
            nat_type,
            client_config,
            server_only_session_init_settings,
        };

        let this = Self::from(inner);
        Ok(CitadelNode::load(
            this,
            account_manager,
            shutdown,
            localset_opt,
        ))
    }

    /// Note: spawning via handle is more efficient than joining futures. Source: https://cafbit.com/post/tokio_internals/
    /// To handle the shutdown process, we need
    /// This will panic if called twice in succession without a proper server reload.
    /// Returns a handle to communicate with the [CitadelNode].
    #[allow(clippy::type_complexity)]
    #[allow(unused_results, unused_must_use)]
    fn load(
        this: CitadelNode<R, T>,
        account_manager: AccountManager<R, R>,
        shutdown: citadel_io::tokio::sync::oneshot::Sender<()>,
        localset_opt: Option<LocalSet>,
    ) -> (
        NodeRemote<R>,
        Pin<Box<dyn RuntimeFuture>>,
        Option<LocalSet>,
        KernelAsyncCallbackHandler<R>,
    ) {
        // Allow the listeners to read data without instantly returning
        // Load the readers
        let read = inner!(this);

        let sess_mgr = read.session_manager.clone();
        let kernel_tx = read.to_kernel.clone();
        let node_type = read.local_node_type;

        let (outbound_send_request_tx, outbound_send_request_rx) =
            BoundedSender::new(MAX_OUTGOING_UNPROCESSED_REQUESTS); // for the Hdp remote
        let kernel_async_callback_handler = KernelAsyncCallbackHandler {
            inner: Arc::new(Mutex::new(KernelAsyncCallbackHandlerInner {
                map: HashMap::new(),
            })),
        };
        let remote = NodeRemote::new(
            outbound_send_request_tx,
            kernel_async_callback_handler.clone(),
            account_manager,
            node_type,
            read.session_manager.local_rebinder(),
            read.session_manager.traffic(),
            read.session_manager.footprint_source(),
        );
        let tt = read
            .session_manager
            .load_server_remote_get_tt(remote.clone());
        let session_manager = read.session_manager.clone();
        let server_only_session_settings = read
            .server_only_session_init_settings
            .clone()
            .unwrap_or_default();

        drop(read);

        let outbound_kernel_request_handler = Self::outbound_kernel_request_handler(
            this.clone(),
            kernel_tx.clone(),
            outbound_send_request_rx,
        );
        let primary_stream_listener = if node_type.is_server() {
            Some(Self::listen_primary(
                this.clone(),
                tt,
                kernel_tx.clone(),
                server_only_session_settings,
            ))
        } else {
            None
        };
        let peer_container = CitadelSessionManager::run_peer_container(session_manager);

        let server_future = async move {
            // The group registry must be back before the first client connects: a connect is
            // what prompts an owner or member to restore its groups.
            if node_type.is_server() {
                sess_mgr.restore_message_groups().await?;
            }
            let res = if let Some(primary_stream_listener) = primary_stream_listener {
                citadel_io::tokio::select! {
                    res0 = outbound_kernel_request_handler => {
                        log::trace!(target: "citadel", "OUTBOUND KERNEL REQUEST HANDLER ENDED: {:?}", res0);
                        res0
                    }

                    res1 = primary_stream_listener => res1,
                    res2 = peer_container => res2,
                }
            } else {
                citadel_io::tokio::select! {
                    res0 = outbound_kernel_request_handler => {
                        log::trace!(target: "citadel", "OUTBOUND KERNEL REQUEST HANDLER ENDED: {:?}", res0);
                        res0
                    }

                    res1 = peer_container => res1,
                }
            };

            // The sessions stop, and drain what they accepted (`link::drain`), before the kernel
            // is told: a message one could not send is reported while the kernel still reads.
            sess_mgr.stop_and_drain().await;

            if kernel_tx.unbounded_send(NodeResult::Shutdown).is_err() {
                log::warn!(target: "citadel", "Unable to send shutdown result to kernel (kernel died prematurely?)");
            }

            // the kernel will wait until the server shuts down to prevent cleanup tasks from being killed too early
            shutdown.send(());

            citadel_io::time::timeout(Duration::from_millis(1000), sess_mgr.shutdown())
                .await
                .map_err(|err| NetworkError::generic(err.to_string()))?;

            log::trace!(target: "citadel", "HdpServer shutting down (future ended)...");

            res
        };

        //handle.load_server_future(server_future);
        (
            remote,
            Box::pin(server_future),
            localset_opt,
            kernel_async_callback_handler,
        )
    }

    /// In impersonal mode, each hypernode needs to check for incoming connections on the primary port.
    /// Once a TcpStream is established, it is passed into the underlying HdpSessionManager and a Session
    /// is created to handle the stream.
    /// In personal mode, if a new connection needs to be forged with another node, then a new SO_REUSE socket
    /// will need to be created that is bound to the local primary port and connected to the adjacent hypernode's
    /// primary port. That socket will be created in the underlying HdpSessionManager during the connection process
    async fn listen_primary(
        server: CitadelNode<R, T>,
        _tt: TimeTracker,
        to_kernel: UnboundedSender<NodeResult<R>>,
        server_only_session_init_settings: ServerOnlySessionInitSettings,
    ) -> Result<(), NetworkError> {
        let primary_port_future = {
            let mut this = inner_mut!(server);
            let listener = this.primary_socket.take().unwrap().into_inner();
            let bind_address = this.bind_address.clone().unwrap();
            let session_manager = this.session_manager.clone();
            let local_nat_type = this.nat_type.clone();
            drop(this);
            Self::primary_session_creator_loop(
                bind_address,
                to_kernel,
                local_nat_type,
                session_manager,
                listener,
                server_only_session_init_settings,
            )
        };

        primary_port_future.await
    }

    async fn primary_session_creator_loop(
        local_bind_addr: T::Addr,
        to_kernel: UnboundedSender<NodeResult<R>>,
        local_nat_type: NatType,
        session_manager: CitadelSessionManager<R, T>,
        mut socket: EarlyAccepted<T::Listener>,
        server_only_session_init_settings: ServerOnlySessionInitSettings,
    ) -> Result<(), NetworkError> {
        loop {
            match socket.next().await {
                Some(Ok((stream, peer_addr))) => {
                    log::trace!(target: "citadel", "Received stream from {peer_addr:?}");
                    let local_bind_addr = T::to_socket_addr(&local_bind_addr);
                    let peer_addr = T::to_socket_addr(&peer_addr);

                    log::trace!(target: "citadel", "[Server] Starting connection with remote={peer_addr:?}");

                    match session_manager.process_new_inbound_connection(
                        local_bind_addr,
                        local_nat_type.clone(),
                        peer_addr,
                        stream,
                        server_only_session_init_settings.clone(),
                    ) {
                        Ok(session) => {
                            spawn!(session);
                        }

                        // A connection over the server's limits is closed (dropped here) and
                        // logged: telling the kernel of each would let it queue without bound.
                        Err(err)
                            if matches!(
                                err.code,
                                ErrorCode::ProvisionalPerIpAtCap | ErrorCode::ProvisionalTotalAtCap
                            ) =>
                        {
                            log::warn!(target: "citadel", "Closing a connection from {peer_addr:?}: {err}");
                        }

                        Err(err) => {
                            to_kernel.unbounded_send(NodeResult::InternalServerError(
                                InternalServerError {
                                    ticket_opt: None,
                                    cid_opt: None,
                                    message: format!(
                                        "HDP Server dropping connection to {peer_addr:?}. Reason: {err}"
                                    ),
                                },
                            ))?;
                        }
                    }
                }

                Some(Err(err)) => {
                    const WSACCEPT_ERROR: i32 = 10093;
                    if err.raw_os_error().unwrap_or(-1) != WSACCEPT_ERROR {
                        log::error!(target: "citadel", "Error accepting stream: {err}");
                    }
                }

                None => {
                    log::error!(target: "citadel", "Primary session listener returned None");
                    return Err(error!(ErrorCode::KernelPrimaryListenerDied));
                }
            }
        }
    }

    async fn outbound_kernel_request_handler(
        this: CitadelNode<R, T>,
        to_kernel_tx: UnboundedSender<NodeResult<R>>,
        mut outbound_send_request_rx: BoundedReceiver<(NodeRequest, Ticket)>,
    ) -> Result<(), NetworkError> {
        let (
            local_node_type,
            session_manager,
            listener_underlying_proto,
            local_nat_type,
            default_client_config,
        ) = {
            let read = inner!(this);
            let local_node_type = read.local_node_type;
            let listener_underlying_proto = read.underlying_proto.clone();

            // We need only the underlying [HdpSessionManager]
            let session_manager = read.session_manager.clone();
            let local_nat_type = read.nat_type.clone();
            let default_client_config = read.client_config.clone();
            // Drop the read handle; we are done with it
            //std::mem::drop(read);
            (
                local_node_type,
                session_manager,
                listener_underlying_proto,
                local_nat_type,
                default_client_config,
            )
        };
        let in_flight_connects =
            InFlightConnects::new(session_manager.link_mode().managed().is_some());

        /// Report a synchronous rejection of an outbound request.
        ///
        /// `cid_opt` must carry the CID of the request being rejected, or the
        /// error never reaches the caller waiting on it. `send_callback_subscription`
        /// registers its listener under `CallbackKey { ticket, session_cid:
        /// request.session_cid() }`, and `session_cid()` is `Some` for
        /// PeerCommand, ReKey, SendObject, PullObject, DeleteObject,
        /// GroupBroadcastCommand, Deregister and Disconnect. `listener_for`
        /// refuses to match a cid-less result against a listener that expects
        /// one, so an
        /// error stamped `None` fell through to the kernel's default handler,
        /// the subscription received nothing, and the SDK loops awaiting it
        /// never terminated: their stream only ends when the receiver drops, and
        /// the receiver is what the hung caller is holding.
        ///
        /// So `register_to_peer` on a session that is no longer Connected, or
        /// `create_group` for a CID no longer in the session map, parked a tokio
        /// task and a callback-map entry permanently, and the real reason
        /// (SessionNotConnected, DispatchSessionNotFound) never reached anyone.
        fn send_error<K: Ratchet>(
            to_kernel_tx: &UnboundedSender<NodeResult<K>>,
            ticket_id: Ticket,
            cid_opt: Option<u64>,
            err: NetworkError,
        ) -> Result<(), NetworkError> {
            let err = err.into_string();
            if to_kernel_tx
                .unbounded_send(NodeResult::InternalServerError(InternalServerError {
                    ticket_opt: Some(ticket_id),
                    cid_opt,
                    message: err.clone(),
                }))
                .is_err()
            {
                log::error!(target: "citadel", "TO_KERNEL_TX Error: {err:?}");
                Err(error!(ErrorCode::KernelDisconnected))
            } else {
                Ok(())
            }
        }

        /// Runs a session the request loop started, reporting its failure, or the failure to
        /// start it, to the caller waiting on `ticket_id`.
        async fn run_initiated<K: Ratchet>(
            initiated: Result<
                impl std::future::Future<Output = Result<(), NetworkError>>,
                NetworkError,
            >,
            to_kernel_tx: &UnboundedSender<NodeResult<K>>,
            ticket_id: Ticket,
            cid_opt: Option<u64>,
        ) {
            let outcome = match initiated {
                Ok(session) => session.await,
                Err(err) => Err(err),
            };
            if let Err(err) = outcome {
                // Only fails once the kernel is gone, which the request loop reports itself.
                let _ = send_error(to_kernel_tx, ticket_id, cid_opt, err);
            }
        }

        while let Some((outbound_request, ticket_id)) = outbound_send_request_rx.recv().await {
            // Read before the match destructures the request: this is the CID
            // the caller's callback listener was registered under, and every
            // rejection below has to carry it. See `send_error`.
            let request_cid = outbound_request.session_cid();
            if let Some(cid) = request_cid {
                if cid == 0 {
                    send_error(
                        &to_kernel_tx,
                        ticket_id,
                        request_cid,
                        error!(
                            ErrorCode::KernelZeroCidRequest,
                            format!("{outbound_request:?}")
                        ),
                    )?;
                    continue;
                }
            }
            match outbound_request {
                NodeRequest::GroupBroadcastCommand(GroupBroadcastCommand {
                    session_cid,
                    command: cmd,
                }) => {
                    if let Err(err) = session_manager.process_outbound_broadcast_command(
                        ticket_id,
                        session_cid,
                        cmd,
                    ) {
                        send_error(&to_kernel_tx, ticket_id, request_cid, err)?;
                    }
                }

                NodeRequest::RegisterToHypernode(RegisterToHypernode {
                    remote_addr: peer_addr,
                    proposed_credentials: credentials,
                    static_security_settings: security_settings,
                    session_password,
                    endpoint,
                    password,
                    cert_verification,
                    admission,
                    recovery_domain,
                }) => {
                    let (session_manager, local_nat_type, listener_underlying_proto) = (
                        session_manager.clone(),
                        local_nat_type.clone(),
                        listener_underlying_proto.clone(),
                    );
                    let (default_client_config, to_kernel_tx) =
                        (default_client_config.clone(), to_kernel_tx.clone());
                    let mut in_flight = in_flight_connects.register(ticket_id);
                    // Spawned, so one slow or unreachable server never holds up the requests
                    // queued behind it.
                    spawn!(async move {
                        let initiate = session_manager.initiate_connection(
                            local_node_type,
                            local_nat_type,
                            HdpSessionInitMode::Register(
                                peer_addr,
                                credentials,
                                endpoint,
                                password,
                                admission.map(AdmissionToken::new),
                                recovery_domain,
                            ),
                            ticket_id,
                            None,
                            listener_underlying_proto,
                            None,
                            None,
                            security_settings,
                            &default_client_config,
                            cert_verification,
                            session_password,
                        );
                        let Some(initiated) = until_aborted(&mut in_flight, initiate).await else {
                            return;
                        };
                        run_initiated(initiated, &to_kernel_tx, ticket_id, request_cid).await
                    });
                }

                request @ (NodeRequest::RecoverAccount(_) | NodeRequest::EnrolDevice(_)) => {
                    let Some(NewDevice {
                        remote_addr: peer_addr,
                        endpoint,
                        static_security_settings: security_settings,
                        session_password,
                        cert_verification,
                        ask,
                    }) = request.into_new_device()
                    else {
                        unreachable!("matched as a new device's request")
                    };
                    let (session_manager, local_nat_type, listener_underlying_proto) = (
                        session_manager.clone(),
                        local_nat_type.clone(),
                        listener_underlying_proto.clone(),
                    );
                    let (default_client_config, to_kernel_tx) =
                        (default_client_config.clone(), to_kernel_tx.clone());
                    // As a registration: a new device whose caller stopped waiting is aborted.
                    let mut in_flight = in_flight_connects.register(ticket_id);
                    spawn!(async move {
                        let initiate = session_manager.initiate_connection(
                            local_node_type,
                            local_nat_type,
                            HdpSessionInitMode::NewDevice(peer_addr, endpoint, ask),
                            ticket_id,
                            None,
                            listener_underlying_proto,
                            None,
                            None,
                            security_settings,
                            &default_client_config,
                            cert_verification,
                            session_password,
                        );
                        let Some(initiated) = until_aborted(&mut in_flight, initiate).await else {
                            return;
                        };
                        run_initiated(initiated, &to_kernel_tx, ticket_id, request_cid).await
                    });
                }

                NodeRequest::ConnectToHypernode(ConnectToHypernode {
                    auth_request: authentication_request,
                    connect_mode,
                    udp_mode,
                    keep_alive_timeout,
                    session_security_settings: security_settings,
                    session_password,
                    cert_verification,
                }) => {
                    let (session_manager, local_nat_type, listener_underlying_proto) = (
                        session_manager.clone(),
                        local_nat_type.clone(),
                        listener_underlying_proto.clone(),
                    );
                    let (default_client_config, to_kernel_tx) =
                        (default_client_config.clone(), to_kernel_tx.clone());
                    let mut in_flight = in_flight_connects.register(ticket_id);
                    // Spawned, so one slow or unreachable server never holds up the requests
                    // queued behind it.
                    spawn!(async move {
                        let initiate = session_manager.initiate_connection(
                            local_node_type,
                            local_nat_type,
                            HdpSessionInitMode::Connect(authentication_request),
                            ticket_id,
                            Some(connect_mode),
                            listener_underlying_proto,
                            Some(udp_mode),
                            keep_alive_timeout.map(|val| (val as i64) * 1_000_000_000),
                            security_settings,
                            &default_client_config,
                            cert_verification,
                            session_password,
                        );
                        let Some(initiated) = until_aborted(&mut in_flight, initiate).await else {
                            return;
                        };
                        run_initiated(initiated, &to_kernel_tx, ticket_id, request_cid).await
                    });
                }

                NodeRequest::DisconnectFromHypernode(DisconnectFromHypernode { session_cid }) => {
                    if let Err(err) = session_manager.initiate_disconnect(session_cid, ticket_id) {
                        send_error(&to_kernel_tx, ticket_id, request_cid, err)?;
                    }
                }

                NodeRequest::ReKey(ReKey {
                    v_conn_type: virtual_target,
                }) => {
                    if let Err(err) = session_manager
                        .initiate_update_entropy_bank_subroutine(virtual_target, ticket_id)
                    {
                        send_error(&to_kernel_tx, ticket_id, request_cid, err)?;
                    }
                }

                NodeRequest::DeregisterFromHypernode(DeregisterFromHypernode {
                    session_cid,
                    v_conn_type: virtual_connection_type,
                }) => {
                    if let Err(err) = session_manager.initiate_deregistration_subroutine(
                        session_cid,
                        virtual_connection_type,
                        ticket_id,
                    ) {
                        send_error(&to_kernel_tx, ticket_id, request_cid, err)?;
                    }
                }

                // TODO: Update this to include security levels (FCM conflicts though)
                NodeRequest::PeerCommand(PeerCommand {
                    session_cid,
                    command: peer_command,
                }) => {
                    if let Err(err) = session_manager
                        .dispatch_peer_command(
                            session_cid,
                            ticket_id,
                            peer_command,
                            SecurityLevel::Standard,
                        )
                        .await
                    {
                        send_error(&to_kernel_tx, ticket_id, request_cid, err)?;
                    }
                }

                NodeRequest::SendObject(SendObject {
                    source: path,
                    chunk_size,
                    session_cid,
                    v_conn_type: virtual_target,
                    transfer_type,
                }) => {
                    if let Err(err) = session_manager.process_outbound_file(
                        ticket_id,
                        chunk_size,
                        path,
                        session_cid,
                        virtual_target,
                        SecurityLevel::Standard,
                        transfer_type,
                    ) {
                        send_error(&to_kernel_tx, ticket_id, request_cid, err)?;
                    }
                }

                NodeRequest::PullObject(PullObject {
                    v_conn,
                    virtual_dir,
                    delete_on_pull,
                    transfer_security_level,
                }) => {
                    if let Err(err) = session_manager.revfs_pull(
                        ticket_id,
                        v_conn.get_session_cid(),
                        v_conn,
                        virtual_dir,
                        delete_on_pull,
                        transfer_security_level,
                    ) {
                        send_error(&to_kernel_tx, ticket_id, request_cid, err)?;
                    }
                }

                NodeRequest::DeleteObject(DeleteObject {
                    v_conn,
                    virtual_dir,
                    security_level,
                }) => {
                    if let Err(err) = session_manager.revfs_delete(
                        ticket_id,
                        v_conn.get_session_cid(),
                        v_conn,
                        virtual_dir,
                        security_level,
                    ) {
                        send_error(&to_kernel_tx, ticket_id, request_cid, err)?;
                    }
                }

                NodeRequest::SetPeerTurnConfig(crate::proto::node_request::SetPeerTurnConfig {
                    session_cid,
                    peer_cid,
                    config,
                }) => {
                    if let Err(err) =
                        session_manager.set_peer_turn_config(session_cid, peer_cid, config)
                    {
                        send_error(&to_kernel_tx, ticket_id, request_cid, err)?;
                    }
                }

                NodeRequest::ProbeServer(crate::proto::node_request::ProbeServer {
                    session_cid,
                    timeout,
                }) => {
                    session_manager.probe_server(session_cid, ticket_id, timeout);
                }

                NodeRequest::AbandonSession(crate::proto::node_request::AbandonSession {
                    session_cid,
                }) => match session_manager.abandon_session(session_cid) {
                    Ok(dropped) => {
                        let to_kernel_tx = to_kernel_tx.clone();
                        spawn!(async move {
                            dropped.await;
                            let done =
                                NodeResult::Disconnect(crate::proto::node_result::Disconnect {
                                    ticket: ticket_id,
                                    cid_opt: Some(session_cid),
                                    success: true,
                                    conn_type: Some(
                                        citadel_types::proto::ClientConnectionType::Server {
                                            session_cid,
                                        },
                                    ),
                                    message: "Abandoned locally".to_string(),
                                    disconnect_token: None,
                                    reason: Some(citadel_link::CloseReason::Local(
                                        citadel_link::ShutdownReason::Abandon,
                                    )),
                                });
                            if to_kernel_tx.unbounded_send(done).is_err() {
                                log::warn!(target: "citadel", "Kernel gone before abandon_session({session_cid}) could be answered");
                            }
                        });
                    }
                    Err(err) => send_error(&to_kernel_tx, ticket_id, request_cid, err)?,
                },

                NodeRequest::RepathSession(crate::proto::node_request::RepathSession {
                    session_cid,
                }) => match session_manager.repath_session(session_cid) {
                    Ok(healing) => {
                        let result = crate::proto::session_repath::RepathResult {
                            ticket: ticket_id,
                            session_cid,
                            healing,
                        };
                        if to_kernel_tx
                            .unbounded_send(NodeResult::Repath(result))
                            .is_err()
                        {
                            log::warn!(target: "citadel", "Kernel gone before repath_session({session_cid}) could be answered");
                        }
                    }
                    Err(err) => send_error(&to_kernel_tx, ticket_id, request_cid, err)?,
                },

                NodeRequest::AbortLink(crate::proto::node_request::AbortLink { ticket }) => {
                    if !in_flight_connects.is_managed() {
                        log::debug!(target: "citadel", "A legacy node does not abort connects; {ticket} runs on");
                    } else {
                        // The claim and the provisional entry go first, so the request read
                        // after this one is admitted whatever stage the aborted task is in.
                        let freed = session_manager.abort_connect(ticket);
                        let signalled = in_flight_connects.abort(ticket);
                        if !(freed || signalled) {
                            log::debug!(target: "citadel", "AbortLink for {ticket}: no connect of it is in flight");
                        }
                    }
                }

                NodeRequest::GetActiveSessions => {
                    if let Err(err) =
                        to_kernel_tx.unbounded_send(NodeResult::SessionList(SessionList {
                            ticket: ticket_id,
                            sessions: ActiveSessions {
                                sessions: session_manager.get_active_sessions(),
                                local_nat_type: local_nat_type.clone(),
                            },
                        }))
                    {
                        send_error(
                            &to_kernel_tx,
                            ticket_id,
                            request_cid,
                            NetworkError::generic(err.to_string()),
                        )?;
                    }
                }

                NodeRequest::Shutdown => {
                    break;
                }
            }
        }

        Ok(())
    }
}

pub(crate) struct CitadelNodeRemoteInner<R: Ratchet> {
    pub callback_handler: KernelAsyncCallbackHandler<R>,
    pub node_type: NodeType,
    pub account_manager: AccountManager<R, R>,
    pub local_rebinder: LocalRebinder,
    pub traffic: crate::proto::traffic::NodeTraffic,
    pub footprint: crate::proto::session_ledger::FootprintSource,
}
