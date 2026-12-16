//! Virtual-connection management for [`StateContainerInner`]: creation,
//! lookup, direct-P2P upgrade, and stream selection.

use super::includes::*;
use super::relay_route::{self, ForgedRoute};
use crate::proto::peer::direct_journal::{DirectJournal, JournaledMessage};
use crate::proto::peer::direct_route;
use crate::proto::peer::negotiation::floor::MessageFloor;
use crate::proto::peer::negotiation::key_epoch::KeyEpochHandle;
use crate::proto::peer::negotiation::reason::PeerClosing;
use crate::proto::peer::p2p_path::P2pPathCell;
use crate::proto::sealable::Sealable;
use citadel_io::{error, ErrorCode};

/// Seals journaled messages again, under the connection's current ratchet, for a re-send.
pub(crate) fn resealer<R: Ratchet>(
    ratchet: Option<R>,
    time_tracker: TimeTracker,
) -> impl Fn(&JournaledMessage) -> Option<Sealable> {
    move |message| {
        let ratchet = ratchet.as_ref()?;
        crate::proto::packet_crafter::group::reseal(
            ratchet,
            time_tracker.get_global_time_ns(),
            message.security_level,
            &message.plaintext,
        )
        .inspect_err(|err| {
            log::error!(target: "citadel", "Could not seal a journaled message for re-send: {err}")
        })
        .ok()
    }
}

/// What happened when a direct route ended.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RouteEnd {
    /// The route had already been replaced or detached, or the connection is gone.
    NotCurrent,
    /// The connection is closing: tear it down as before.
    ConnectionClosed,
    /// The connection is live and now runs over the server relay.
    FellBack,
}

impl<R: Ratchet> StateContainerInner<R> {
    /// Attempts to find the direct p2p stream. If not found, will use the default
    /// to_server stream. Note: the underlying crypto is still the same
    ///
    /// Returns None if neither the peer connection nor the C2S connection exist,
    /// which can happen during shutdown when connections are being torn down.
    pub fn get_preferred_stream(&self, peer_cid: u64) -> Option<&OutboundPrimaryStreamSender> {
        fn get_inner<R: Ratchet>(
            this: &StateContainerInner<R>,
            peer_cid: u64,
        ) -> Option<&OutboundPrimaryStreamSender> {
            Some(
                &this
                    .active_virtual_connections
                    .get(&peer_cid)?
                    .endpoint_container
                    .as_ref()?
                    .direct_p2p_remote
                    .as_ref()?
                    .p2p_primary_stream,
            )
        }

        // Try peer connection first, then fall back to C2S
        get_inner(self, peer_cid).or_else(|| get_inner(self, C2S_IDENTITY_CID))
    }

    /// The stream files to and from `peer_cid` take, and everything said about them: its direct
    /// one, unless the pair keeps files on the server relay.
    pub(crate) fn get_file_stream(&self, peer_cid: u64) -> Option<&OutboundPrimaryStreamSender> {
        let path = self.get_endpoint_container(peer_cid).map(|endpoint| {
            endpoint
                .p2p_path
                .path_of(citadel_types::proto::PathClass::File)
        });
        match path {
            Ok(crate::proto::peer::p2p_path::P2pPath::ServerRelay) => {
                self.get_preferred_stream(C2S_IDENTITY_CID)
            }
            _ => self.get_preferred_stream(peer_cid),
        }
    }

    /// The inner P2P handles will get dropped, causing the connections to end
    pub fn end_connections(&mut self) {
        self.active_virtual_connections.clear();
    }

    /// In order for the upgrade to work, the peer_addr must be reflective of the peer_addr present when
    /// receiving the packet. As such, the direct p2p-stream MUST have sent the packet
    ///
    /// `implcid`: Local CID for deterministic tie-breaker when simultaneous connections occur.
    /// Pass 0 for C2S connections (no tie-breaking needed).
    ///
    /// `p2p_disconnect_notifier`: Optional oneshot sender for disconnect notification.
    /// When the P2P connection ends, this sender will be triggered, allowing the receiver
    /// to forward the disconnect signal to the kernel. Pass None for C2S connections.
    pub(crate) fn insert_direct_p2p_connection(
        &mut self,
        provisional: DirectP2PRemote,
        peer_cid: u64,
        implcid: u64,
        p2p_disconnect_notifier: Option<
            citadel_io::tokio::sync::oneshot::Sender<P2PDisconnectSignal>,
        >,
    ) -> Result<(), NetworkError> {
        let time_tracker = self.time_tracker;
        if let Some(vconn) = self.active_virtual_connections.get_mut(&peer_cid) {
            if let Some(endpoint_container) = vconn.endpoint_container.as_mut() {
                let reseal = resealer(
                    endpoint_container.ratchet_manager.get_ratchet(None),
                    time_tracker,
                );
                let installed = direct_route::attach(
                    &mut endpoint_container.direct_p2p_remote,
                    provisional,
                    implcid,
                    peer_cid,
                    &mut endpoint_container.direct_journal.lock(),
                    reseal,
                );
                if !installed {
                    return Ok(());
                }
                // By setting the below value, all outbound packets will use
                // this direct conn over the proxied TURN-like connection
                vconn.sender = endpoint_container
                    .direct_p2p_remote
                    .as_ref()
                    .map(|remote| (None, remote.p2p_primary_stream.clone())); // setting this will allow the UDP stream to be upgraded too

                // Set the P2P disconnect notifier for bidirectional disconnect propagation (P2P only)
                if let Some(notifier) = p2p_disconnect_notifier {
                    if endpoint_container.p2p_disconnect_notifier.is_some() {
                        log::warn!(target: "citadel", "Replacing existing P2P disconnect notifier for peer {peer_cid}");
                    }
                    endpoint_container.p2p_disconnect_notifier = Some(notifier);
                }

                return Ok(());
            }
        }

        Err(error!(ErrorCode::StateVconnUpgradeFailed))
    }

    /// The unacknowledged-message journal of `peer_cid`'s direct route, when its traffic runs over
    /// one. `None` on the server relay and for the C2S connection, whose stream is journaled
    /// frame by frame instead (`proto::link::journal`).
    pub(crate) fn direct_journal_for(
        &self,
        peer_cid: u64,
    ) -> Option<&citadel_io::Mutex<DirectJournal>> {
        if peer_cid == C2S_IDENTITY_CID {
            return None;
        }
        let endpoint = self
            .active_virtual_connections
            .get(&peer_cid)?
            .endpoint_container
            .as_ref()?;
        endpoint.direct_p2p_remote.as_ref()?;
        Some(&endpoint.direct_journal)
    }

    /// Ends the current direct route to `peer_cid` from this side, as its loss would: the peer
    /// reported losing it, so this side's transport has not noticed yet.
    pub(crate) fn cut_direct_route(&mut self, peer_cid: u64) -> RouteEnd {
        let route_id = self
            .active_virtual_connections
            .get(&peer_cid)
            .and_then(|vconn| vconn.endpoint_container.as_ref())
            .and_then(|endpoint| endpoint.direct_p2p_remote.as_ref())
            .map(|remote| remote.route_id);
        match route_id {
            Some(route_id) => self.fall_back_to_server_relay(peer_cid, route_id),
            None => RouteEnd::NotCurrent,
        }
    }

    /// The direct route `route_id` to `peer_cid` ended. When it is still the connection's route
    /// and the connection is live, traffic falls back to the server relay: the route is detached,
    /// every message it had not delivered is re-sent over the relay ahead of anything new, and the
    /// path cell reports [`P2pPath::ServerRelay`](crate::proto::peer::p2p_path::P2pPath) so the
    /// campaign can retry. The channel stays open throughout.
    pub(crate) fn fall_back_to_server_relay(&mut self, peer_cid: u64, route_id: u64) -> RouteEnd {
        let time_tracker = self.time_tracker;
        let is_current = self
            .active_virtual_connections
            .get(&peer_cid)
            .and_then(|vconn| vconn.endpoint_container.as_ref())
            .and_then(|endpoint| endpoint.direct_p2p_remote.as_ref())
            .is_some_and(|remote| remote.route_id == route_id);
        if !is_current {
            return RouteEnd::NotCurrent;
        }
        let is_active = self
            .active_virtual_connections
            .get(&peer_cid)
            .is_some_and(|vconn| vconn.is_active.load(Ordering::SeqCst));
        if !is_active {
            return RouteEnd::ConnectionClosed;
        }

        self.remove_udp_channel(peer_cid);
        let Some(relay) = self.get_preferred_stream(C2S_IDENTITY_CID).cloned() else {
            return RouteEnd::ConnectionClosed;
        };
        let Some(vconn) = self.active_virtual_connections.get_mut(&peer_cid) else {
            return RouteEnd::NotCurrent;
        };
        vconn.sender = None;
        let Some(endpoint) = vconn.endpoint_container.as_mut() else {
            return RouteEnd::NotCurrent;
        };
        // Dropping the remote fires its stopper; its handler is already on its way out.
        drop(endpoint.direct_p2p_remote.take());
        let reseal = resealer(endpoint.ratchet_manager.get_ratchet(None), time_tracker);
        let resent = endpoint.direct_journal.lock().drain_onto(&relay, reseal);
        endpoint.p2p_path.fall_back_to_server_relay();
        log::warn!(target: "citadel", "Direct route to peer {peer_cid} ended; fell back to the server relay and re-sent {resent} unacknowledged message(s)");
        // Transfers are NOT failed here: C2S is up, so a transfer's completion (its final ack
        // travels over C2S) can still arrive, and failing on the direct stream's end used to beat
        // it. A transfer that really stalls ends by its own group timeouts, or by the Disconnect
        // rebound if the connection itself ends.
        RouteEnd::FellBack
    }

    #[allow(unused_results)]
    #[allow(clippy::too_many_arguments)]
    pub fn create_virtual_connection<T: PlatformOps>(
        &mut self,
        default_security_settings: SessionSecuritySettings,
        channel_ticket: Ticket,
        target_cid: u64,
        virtual_connection_type: VirtualConnectionType,
        endpoint_crypto: PeerSessionCrypto<R>,
        sess: &CitadelSession<R, T>,
        file_transfer_compatible: bool,
        p2p_connection_id: Ticket,
        peer_protocol_version: Option<u32>,
    ) -> Result<PeerChannel<R>, NetworkError> {
        // The ratchet manager's sends wait for credit, which the message sender returns as each
        // message reaches the stream (`proto::send_credit`).
        let (tx_ratchet_manager_to_outbound, rx_from_ratchet_manager_to_outbound) =
            unbounded_channel();
        let send_credit = crate::proto::send_credit::SendCredit::new(
            crate::proto::send_credit::SEND_CREDIT_BYTES,
        );
        let tx_ratchet_manager_to_outbound = crate::proto::send_credit::CreditedSender::new(
            tx_ratchet_manager_to_outbound,
            send_credit.clone(),
        );
        let (tx_to_outbound, rx_for_outbound) =
            crate::proto::outbound_sender::channel(MAX_OUTGOING_UNPROCESSED_REQUESTS);
        let (rekey_tx, mut rekey_rx) = tokio::sync::mpsc::unbounded_channel::<R>();
        // Ratchet manager's messages, to the outbound sender
        let task_outbound = crate::proto::session_unsent::forward_to_sender(
            rx_from_ratchet_manager_to_outbound,
            tx_to_outbound,
            inner!(sess.stopper_tx).subscribe(),
            self.kernel_tx.clone(),
            virtual_connection_type,
            send_credit.clone(),
        );

        let kernel_tx = self.kernel_tx.clone();
        let session_cid = virtual_connection_type.get_session_cid();
        let triggered_rekeys = self.triggered_rekeys.clone();
        // On each rekey finished, take the received ratchet, R, and send it through the kernel_tx
        let task_rekey_finished_listener = async move {
            while let Some(rekey_finished) = rekey_rx.recv().await {
                let mut lock = triggered_rekeys.lock();
                // An exact lookup, not a scan. The scan matched on target_cid
                // and took whichever entry hash order produced, so with more
                // than one entry for a CID -- which a leaked failure made
                // ordinary -- a success could be reported against the wrong
                // ticket.
                if let Some(ticket) = lock.remove(&target_cid) {
                    let result = NodeResult::ReKeyResult(ReKeyResult {
                        ticket,
                        status: ReKeyReturnType::Success {
                            version: rekey_finished.version(),
                        },
                        session_cid,
                    });
                    if let Err(err) = kernel_tx.unbounded_send(result) {
                        citadel_logging::error!(target: "citadel", "Failed to send rekey result for {virtual_connection_type}: {err:?}");
                        break;
                    }
                }
            }
        };

        let password_cid_index = match virtual_connection_type {
            VirtualConnectionType::LocalGroupPeer { .. } => target_cid, // TODO make sure this is right
            VirtualConnectionType::LocalGroupServer { .. } => C2S_IDENTITY_CID,
            _ => {
                panic!("HyperWAN functionality not yet enabled");
            }
        };

        let psks = self
            .get_session_password(password_cid_index)
            .cloned()
            .ok_or_else(|| error!(ErrorCode::StateVconnNoSessionPassword, target_cid))?;

        let (tx_to_ratchet_manager_inbound, rx_for_ratchet_manager) = unbounded_channel();

        let ratchet_manager = ProtocolRatchetManager::new(
            Box::new(tx_ratchet_manager_to_outbound),
            Box::new(UnboundedReceiverStream::new(rx_for_ratchet_manager)),
            endpoint_crypto,
            psks.as_ref(),
        );

        let is_active = Arc::new(AtomicBool::new(true));

        let protocol_messenger = ProtocolMessenger::new(
            ratchet_manager.clone(),
            default_security_settings.secrecy_mode,
            Some(rekey_tx),
            is_active.clone(),
            crate::proto::session_unsent::report_handed_back(self.kernel_tx.clone()),
            crate::proto::send_credit::perfect_queue_window(),
        );

        // This will automatically take inbound messages, order them, and forward them to the ratchet manager for processing
        // where the ratchet manager will automatically forward the processed messages to the protocol_messenger above
        let to_channel = OrderedChannel::new(tx_to_ratchet_manager_inbound);

        // We don't need an inbound task since:
        // [*] Inbound messages get passed like usual to the ordered channel (1)
        // [*] The ordered channel passes the message to the ratchet manager (2)
        // [*] the ratchet manager passes to the protocol messenger (3)
        // [*] the protocol messenger gets polled for messages (4)

        let is_server = sess.is_server;

        let combined_task = async move {
            tokio::select! {
                _ = task_rekey_finished_listener => {}
                _ = task_outbound => {}
            };

            citadel_logging::warn!(target: "citadel", "Combined task for {virtual_connection_type} ended (is_server: {is_server})");
        };

        spawn!(combined_task);

        // Build disconnect token for P2P connections
        let disconnect_token = match virtual_connection_type {
            VirtualConnectionType::LocalGroupPeer { session_cid, .. } => Some(DisconnectToken {
                cid: session_cid,
                connection_id: p2p_connection_id,
            }),
            _ => None, // C2S connections don't use P2P disconnect tokens in the channel
        };

        let p2p_path = P2pPathCell::server_relayed();
        if let VirtualConnectionType::LocalGroupPeer { .. } = virtual_connection_type {
            self.relay_index
                .register(target_cid, p2p_path.byte_counters());
        }
        let message_floor = Arc::new(MessageFloor::new());
        let key_epoch = disconnect_token.map(|token| {
            KeyEpochHandle::new(
                ratchet_manager.clone(),
                message_floor.clone(),
                citadel_negotiation::ConnectionId(token.connection_id.0),
                sess.max_security_level,
            )
        });
        let (udp_restored, restored_udp) = match virtual_connection_type {
            VirtualConnectionType::LocalGroupPeer { .. } => {
                let (tx, rx) = unbounded_channel();
                (Some(tx), Some(rx))
            }
            _ => (None, None),
        };
        let peer_closing = PeerClosing::default();
        let peer_channel = PeerChannel::new(
            self.node_remote.clone(),
            target_cid,
            virtual_connection_type,
            channel_ticket,
            default_security_settings,
            is_active.clone(),
            protocol_messenger,
            disconnect_token,
            p2p_path.clone(),
            peer_protocol_version,
            restored_udp,
            peer_closing.clone(),
            key_epoch,
        );

        CitadelSession::spawn_message_sender_function(
            sess.clone(),
            virtual_connection_type,
            rx_for_outbound,
            crate::proto::session_unsent::Feed::HandsOverOnStop(send_credit),
        );

        let endpoint_container = Some(EndpointChannelContainer {
            direct_p2p_remote: None,
            p2p_path,
            direct_journal: Default::default(),
            direct_probe: None,
            ratchet_manager,
            channel_signal: None,
            to_ordered_local_channel: to_channel,
            to_unordered_local_channel: None,
            file_transfer_compatible,
            // P2P disconnect notifier - set to None initially, will be populated
            // by p2p_conn_handler when P2P stream is established
            p2p_disconnect_notifier: None,
            udp_restored,
            message_floor,
            wave_binding: WaveBinding::Bound,
        });
        if let VirtualConnectionType::LocalGroupPeer { .. } = virtual_connection_type {
            self.peer_closings
                .insert(target_cid, (p2p_connection_id, peer_closing));
        }

        // For C2S connections, get the adjacent NAT type from the session
        // For P2P connections, this will be updated later during hole punching
        let adjacent_nat_type = (*sess.adjacent_nat_type).clone();

        let vconn = VirtualConnection {
            last_delivered_message_timestamp: DualRwLock::from(None),
            connection_type: virtual_connection_type,
            is_active,
            sender: None,
            endpoint_container,
            adjacent_nat_type,
            p2p_connection_id,
            // Client side: this node never runs the server's peer teardown, so
            // there is no incarnation question to answer here.
            peer_session_init_time: None,
            peer_device: None,
            forged: None,
        };

        // Guard: when both peers call connect_to_peer() simultaneously, two independent
        // Kex sequences complete, each calling create_virtual_connection(). The second call
        // would overwrite the first vconn, dropping its ratchet_manager and killing any
        // in-flight operations (e.g., rekey). Skip the insert if an active vconn already
        // exists — the first connection is valid and should be preserved.
        // During reconnect, the old vconn is marked inactive by disconnect processing,
        // so the overwrite proceeds correctly.
        if self.has_live_peer_connection(target_cid) {
            log::info!(target: "citadel",
                "Active vconn for peer {target_cid} already exists (simultaneous connect race), \
                 dropping duplicate Kex result");
            // Err so callers skip PeerChannelCreated and hole punch (they treat this as a
            // benign "duplicate suppressed", not a session failure). The new vconn drops here;
            // its Drop calls ratchet_manager.shutdown(), safe — it was never connected to a stream.
            return Err(error!(ErrorCode::StateVconnSimultaneousRace, target_cid));
        }

        // Clear any stale ratchet for this peer — the new connection
        // supersedes it and provides a fresh ratchet via the new vconn.
        self.peer_keys.forget_stale_ratchet(target_cid);

        self.active_virtual_connections.insert(target_cid, vconn);

        Ok(peer_channel)
    }

    /// Whether `peer_cid` has a live P2P connection: an active vconn with endpoint crypto. The
    /// first connection of a pair wins, so a key exchange that starts (or finishes) while one is
    /// live is a duplicate, the losing half of a simultaneous dial. The live connection's state
    /// in `peer_kem_states` -- which holds the sender of its UDP channel offer and its hole
    /// punch's cancel handle -- must then be left alone: replacing it withdraws that offer for
    /// good, and the application reads that as "this connection will never carry UDP".
    /// What the peer said on a connection's lane about why it is closing it: its latest
    /// connection, or the one `connection` names (`None` if a later one has replaced it).
    pub(crate) fn peer_closing_of(
        &self,
        peer_cid: u64,
        connection: Option<Ticket>,
    ) -> Option<PeerClosing> {
        let (latest, closing) = self.peer_closings.get(&peer_cid)?;
        connection
            .is_none_or(|connection| connection == *latest)
            .then(|| closing.clone())
    }

    pub(crate) fn has_live_peer_connection(&self, peer_cid: u64) -> bool {
        self.active_virtual_connections
            .get(&peer_cid)
            .is_some_and(|vconn| {
                vconn.is_active.load(Ordering::SeqCst) && vconn.endpoint_container.is_some()
            })
    }

    /// Note: the `endpoint_crypto` container needs to be Some in order for transfer to occur between peers w/o encryption/decryption at the center point
    /// GROUP packets and PEER_CMD::CHANNEL packets bypass the central node's encryption/decryption phase
    /// `peer_session_init_time` identifies WHICH incarnation of `target_cid`'s
    /// session this vConn was forged with -- see the field. The server holds
    /// both sessions at the moment it forges the pair, so it is the only place
    /// that can answer it.
    pub fn insert_new_virtual_connection_as_server(
        &mut self,
        target_cid: u64,
        connection_type: VirtualConnectionType,
        target_udp_sender: Option<OutboundUdpSender>,
        target_tcp_sender: OutboundPrimaryStreamSender,
        peer_session: (Instant, citadel_user::device_cert::DeviceId),
        forged: ForgedRoute,
    ) {
        let (peer_session_init_time, peer_device) = peer_session;
        let val = VirtualConnection {
            last_delivered_message_timestamp: DualRwLock::from(None),
            endpoint_container: None,
            sender: Some((target_udp_sender, target_tcp_sender)),
            connection_type,
            is_active: Arc::new(AtomicBool::new(true)),
            adjacent_nat_type: None, // Server doesn't have direct NAT info for clients
            p2p_connection_id: Ticket(0), // Server doesn't track P2P connection IDs
            peer_session_init_time: Some(peer_session_init_time),
            peer_device: Some(peer_device),
            forged: Some(forged),
        };
        if relay_route::forge_route(&mut self.active_virtual_connections, target_cid, val) {
            log::info!(target: "citadel", "Route to {target_cid} forged over the existing one, keeping its is_active");
        }

        log::trace!(target: "citadel", "Vconn {} -> {} established", connection_type.get_session_cid(), target_cid);
    }

    pub fn get_virtual_connection_crypto(&self, peer_cid: u64) -> Option<&PeerSessionCrypto<R>> {
        Some(
            self.active_virtual_connections
                .get(&peer_cid)?
                .endpoint_container
                .as_ref()?
                .ratchet_manager
                .session_crypto_state(),
        )
    }

    pub fn get_virtual_connection_mut(
        &mut self,
        target_cid: u64,
    ) -> Result<&mut VirtualConnection<R>, NetworkError> {
        if let Some(vconn) = self.active_virtual_connections.get_mut(&target_cid) {
            Ok(vconn)
        } else {
            Err(error!(ErrorCode::StateVconnNotFound, target_cid))
        }
    }

    pub fn get_virtual_connection(
        &self,
        target_cid: u64,
    ) -> Result<&VirtualConnection<R>, NetworkError> {
        if let Some(vconn) = self.active_virtual_connections.get(&target_cid) {
            Ok(vconn)
        } else {
            Err(error!(ErrorCode::StateVconnNotFound, target_cid))
        }
    }

    pub fn get_endpoint_container_mut(
        &mut self,
        target_cid: u64,
    ) -> Result<&mut EndpointChannelContainer<R>, NetworkError> {
        let v_conn = self.get_virtual_connection_mut(target_cid)?;
        if let Some(endpoint_container) = v_conn.endpoint_container.as_mut() {
            Ok(endpoint_container)
        } else {
            Err(error!(
                ErrorCode::StateEndpointContainerNotFound,
                target_cid
            ))
        }
    }

    pub fn get_endpoint_container(
        &self,
        target_cid: u64,
    ) -> Result<&EndpointChannelContainer<R>, NetworkError> {
        let v_conn = self.get_virtual_connection(target_cid)?;
        if let Some(endpoint_container) = v_conn.endpoint_container.as_ref() {
            Ok(endpoint_container)
        } else {
            Err(error!(
                ErrorCode::StateEndpointContainerNotFound,
                target_cid
            ))
        }
    }

    pub(super) fn get_primary_stream(&self) -> Option<&OutboundPrimaryStreamSender> {
        self.get_virtual_connection(C2S_IDENTITY_CID)
            .ok()?
            .endpoint_container
            .as_ref()?
            .get_direct_p2p_primary_stream()
    }
}
