//! Channel plumbing for [`StateContainerInner`]: UDP channel install/removal,
//! ordered/unordered data forwarding, and C2S virtual-connection setup.

use super::includes::*;

impl<R: Ratchet> StateContainerInner<R> {
    /// Declares a group id consumed by an object transfer, which will never
    /// arrive at the ordered channel as a message.
    ///
    /// Object transfers and messages draw group ids from the same per-endpoint
    /// counter, and the ordered channel is sequenced by that id. Without this,
    /// the first message after any file transfer waits for an id that does not
    /// exist -- and so does every message after it, for the life of the
    /// connection, while the sender's send keeps reporting success.
    pub fn skip_non_message_group(&self, target_cid: u64, group_id: u64) {
        if let Ok(endpoint_container) = self.get_endpoint_container(target_cid) {
            endpoint_container.to_ordered_local_channel.skip(group_id);
        }
    }

    /// This assumes the data has reached its destination endpoint, and must be forwarded to the channel
    /// (thus bypassing the unordered kernel)
    /// `version` and `security_level` are the frame's authenticated header fields, which the
    /// connection's message floor screens (§5.3 C4/C5).
    pub fn forward_data_to_ordered_channel(
        &self,
        target_cid: u64,
        group_id: u64,
        version: u32,
        security_level: SecurityLevel,
        mut data: RatchetMessage<MessengerLayerOrderedMessage<UserMessage>>,
    ) -> Result<(), NetworkError> {
        // `&self`: the OrderedChannel is interior-mutable, so per-vconn ordered delivery only needs a
        // read lock on the StateContainer — concurrent vconns no longer serialize on the write lock.
        let endpoint_container = self.get_endpoint_container(target_cid)?;
        endpoint_container
            .message_floor
            .screen(version, security_level, &mut data);
        endpoint_container
            .to_ordered_local_channel
            .on_packet_received(group_id, data)
            .map_err(|err| NetworkError::generic(err.to_string()))
    }

    /// This assumes the data has reached its destination endpoint, and must be forwarded to the channel
    /// (thus bypassing the unordered kernel)
    pub fn forward_data_to_unordered_channel(&self, target_cid: u64, data: SecBuffer) -> bool {
        if let Some(vconn) = self.active_virtual_connections.get(&target_cid) {
            if let Some(channel) = vconn.endpoint_container.as_ref() {
                if let Some(unordered_channel) = channel.to_unordered_local_channel.as_ref() {
                    return unordered_channel.to_channel.unbounded_send(data).is_ok();
                }
            }
        }

        log::warn!(target: "citadel", "Attempted to forward data to unordered channel, but, one or more containers were not present");

        false
    }

    // Requirements: A TCP/reliable ordered conn channel must already be setup in order for the connection to continue
    pub fn insert_udp_channel(
        &mut self,
        target_cid: u64,
        v_conn: VirtualConnectionType,
        ticket: Ticket,
        to_udp_stream: OutboundUdpSender,
        stopper_tx: citadel_io::tokio::sync::oneshot::Sender<()>,
    ) -> Option<UdpChannel<R>> {
        if let Some(p2p_container) = self.active_virtual_connections.get_mut(&target_cid) {
            if let Some((sender, _)) = p2p_container.sender.as_mut() {
                *sender = Some(to_udp_stream.clone());
                if let Some(p2p_endpoint_container) = p2p_container.endpoint_container.as_mut() {
                    let (to_channel, rx) = unbounded();
                    // Build disconnect token from the vconn's p2p_connection_id
                    let disconnect_token = match v_conn {
                        VirtualConnectionType::LocalGroupPeer { session_cid, .. } => {
                            Some(DisconnectToken {
                                cid: session_cid,
                                connection_id: p2p_container.p2p_connection_id,
                            })
                        }
                        _ => None,
                    };
                    let current = CurrentUdpChannel::new();
                    let udp_channel = UdpChannel::new(
                        to_udp_stream,
                        rx,
                        target_cid,
                        v_conn,
                        ticket,
                        p2p_container.is_active.clone(),
                        self.node_remote.clone(),
                        disconnect_token,
                        current.flag(),
                    );
                    // Replacing the slot drops the previous channel's container, which lowers
                    // that channel's `current` flag.
                    p2p_endpoint_container.to_unordered_local_channel =
                        Some(UnorderedChannelContainer {
                            to_channel,
                            stopper_tx,
                            _current: current,
                        });
                    // data can now be forwarded
                    Some(udp_channel)
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        }
    }

    pub fn remove_udp_channel(&mut self, target_cid: u64) {
        if let Some(p2p_container) = self.active_virtual_connections.get_mut(&target_cid) {
            if let Some((sender, _)) = p2p_container.sender.as_mut() {
                if let Some(p2p_endpoint_container) = p2p_container.endpoint_container.as_mut() {
                    if let Some(channel) = p2p_endpoint_container.to_unordered_local_channel.take()
                    {
                        let _ = channel.stopper_tx.send(());
                    }
                    *sender = None;
                }
            }
        }
    }

    /// Server: the crypto of a session admitted at connect STAGE0, built from the bundle its SYN
    /// was sealed under and the ratchet the SYN negotiated. It is this session's alone: the
    /// account's CNAC crypto, which a client's session uses, is never installed into, so a
    /// second device's login cannot reset the first's ratchet.
    pub(crate) fn admitted_session_crypto(&self) -> Option<PeerSessionCrypto<R>> {
        let (_, bundle) = self.pre_connect_state.bundle.clone()?;
        let generated = self.pre_connect_state.generated_ratchet.clone()?;
        Some(PeerSessionCrypto::new(
            citadel_crypt::toolset::Toolset::from((bundle, generated)),
            false,
        ))
    }

    /// This should be ran at the beginning of a session to provide ordered delivery to clients
    #[allow(unused_results)]
    /// `endpoint_crypto` is the session's own: on a client the account's (one device), on a
    /// server [`Self::admitted_session_crypto`], since several devices of the account may be
    /// signed in, each with its own crypto.
    pub fn init_new_c2s_virtual_connection<T: PlatformOps>(
        &mut self,
        endpoint_crypto: PeerSessionCrypto<R>,
        channel_ticket: Ticket,
        session_cid: u64,
        session: &CitadelSession<R, T>,
        adjacent_protocol_version: u32,
    ) -> PeerChannel<R> {
        self.adjacent_protocol_version = Some(adjacent_protocol_version);
        // An end too old to journal neither keeps nor acknowledges frames; the session is then
        // never held for a reattach (`link::swap::hold_for`).
        if !crate::constants::protocol_version_at_least(
            Some(adjacent_protocol_version),
            crate::constants::LINK_JOURNAL_SINCE,
        ) {
            if let Some(ledger) = session.link.ledger() {
                ledger.off();
            }
        }
        let security_settings = self
            .session_security_settings
            .expect("Should be set at beginning of session or on first SYN packet");

        let channel = self
            .create_virtual_connection(
                security_settings,
                channel_ticket,
                C2S_IDENTITY_CID,
                VirtualConnectionType::LocalGroupServer { session_cid },
                endpoint_crypto,
                session,
                true,
                Ticket(0), // C2S connections don't need P2P connection IDs
                Some(adjacent_protocol_version),
            )
            .expect("C2S connections never hit simultaneous connect guard");

        let p2p_remote = DirectP2PRemote {
            stopper: None,
            p2p_primary_stream: session
                .to_primary_stream
                .clone()
                .expect("Should be set at beginning of session or on first SYN packet"),
            from_listener: false,
            route_id: crate::proto::peer::p2p_conn_handler::next_route_id(),
        };

        // C2S connections don't have simultaneous connect races, so pass implcid=0
        self.insert_direct_p2p_connection(p2p_remote, C2S_IDENTITY_CID, 0, None)
            .expect("C2S insertion should not fail");

        if let Some(udp_alerter) = self.tcp_loaded_status.take() {
            let _ = udp_alerter.send(());
        }

        channel
    }

    /// Resolves once the C2S virtual connection exists, which the UDP loader needs
    /// before it can attach a channel. A punch that finishes after connect (see
    /// `install_udp_channel_pair_if_punch_pending`) finds it already there; parking
    /// the sender for `init_new_c2s_virtual_connection`, which has already run,
    /// would leave the loader waiting forever.
    pub fn setup_tcp_alert_if_udp_c2s(&mut self) -> citadel_io::tokio::sync::oneshot::Receiver<()> {
        let (tx, rx) = citadel_io::tokio::sync::oneshot::channel();
        if self
            .active_virtual_connections
            .contains_key(&C2S_IDENTITY_CID)
        {
            let _ = tx.send(());
        } else {
            self.tcp_loaded_status = Some(tx);
        }
        rx
    }
}
