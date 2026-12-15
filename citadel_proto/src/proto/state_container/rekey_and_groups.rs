//! Rekey initiation and group-broadcast handling for [`StateContainerInner`].

use super::includes::*;
use crate::proto::packet_processor::peer::group_commit_ack;
use crate::proto::peer::group_relay;
use crate::proto::peer::group_send_window::Credit;
use citadel_io::{error, ErrorCode};
use citadel_types::proto::{GroupDelivery, GroupHierarchyMode, NotRelayed};

impl<R: Ratchet> StateContainerInner<R> {
    #[allow(unused_results)]
    pub(crate) fn initiate_rekey(
        &mut self,
        virtual_target: VirtualTargetType,
        ticket: Option<Ticket>,
    ) -> Result<(), NetworkError> {
        fn return_already_in_progress<R: Ratchet>(
            kernel_tx: &UnboundedSender<NodeResult<R>>,
            ticket: Ticket,
            session_cid: u64,
        ) -> Result<(), NetworkError> {
            kernel_tx
                .unbounded_send(NodeResult::ReKeyResult(ReKeyResult {
                    ticket,
                    status: ReKeyReturnType::AlreadyInProgress,
                    session_cid,
                }))
                .map_err(|err| NetworkError::generic(err.to_string()))
        }

        let ticket = ticket.unwrap_or_default();

        if !self.state.is_connected() {
            return Err(error!(ErrorCode::StateRekeyNotConnected));
        }

        let (session_cid, target_cid) = match virtual_target {
            VirtualConnectionType::LocalGroupServer { session_cid } => {
                (session_cid, C2S_IDENTITY_CID)
            }

            VirtualConnectionType::LocalGroupPeer {
                peer_cid,
                session_cid,
            } => (session_cid, peer_cid),

            _ => return Err(error!(ErrorCode::StateExternalGroupNotImplemented)),
        };

        let v_conn = self.get_endpoint_container(target_cid)?;
        if v_conn.ratchet_manager.is_rekeying() {
            return return_already_in_progress(&self.kernel_tx, ticket, session_cid);
        }

        // Claim this target CID for the duration of the rekey.
        //
        // Keyed by target_cid alone. It used to be keyed by (target_cid,
        // ticket), which made this check dead: a Ticket is unique per request,
        // so `insert` never returned `Some` and the AlreadyInProgress branch
        // was unreachable.
        if self
            .triggered_rekeys
            .lock()
            .insert(target_cid, ticket)
            .is_some()
        {
            return return_already_in_progress(&self.kernel_tx, ticket, session_cid);
        }

        let to_kernel = self.kernel_tx.clone();
        let triggered_rekeys = self.triggered_rekeys.clone();

        let ratchet_manager = v_conn.ratchet_manager.clone();
        let task = async move {
            if let Err(err) = ratchet_manager.trigger_rekey(true).await {
                // Release the claim on the FAILURE path too.
                //
                // It was only ever released by the completion listener, which
                // runs on success. So one transient failure left an entry that
                // never went away -- and the listener, matching on target_cid,
                // then consumed it when a LATER rekey succeeded, reporting that
                // success against the failed rekey's ticket. The ticket
                // actually waiting heard nothing, and the SDK's `rekey()` hung
                // on it. With the map keyed by target_cid this would instead
                // wedge the CID permanently in AlreadyInProgress, which is why
                // the two halves of this fix belong together.
                triggered_rekeys.lock().remove(&target_cid);
                if let Err(err) = to_kernel.unbounded_send(NodeResult::ReKeyResult(ReKeyResult {
                    ticket,
                    status: ReKeyReturnType::Failure { err },
                    session_cid,
                })) {
                    log::error!(target: "citadel", "Unable to send ReKeyResult to kernel: {err}");
                }
            }
        };

        spawn!(task);

        Ok(())
    }

    pub(crate) fn process_outbound_broadcast_command(
        &mut self,
        ticket: Ticket,
        command: &GroupBroadcast,
        credit: Option<Credit>,
    ) -> Result<(), NetworkError> {
        let result = self.process_outbound_group_command(ticket, command, credit);
        // A Create founds a state, a Kick commits; either is kept before the next command.
        self.save_changed_group_states();
        result
    }

    fn process_outbound_group_command(
        &mut self,
        ticket: Ticket,
        command: &GroupBroadcast,
        credit: Option<Credit>,
    ) -> Result<(), NetworkError> {
        if !self.state.is_connected() {
            log::warn!(target: "citadel", "Unable to execute group command since session is not connected");
            // A message has a sender waiting on its outcome: tell it, rather than let a send that
            // returned `Ok` vanish. Other commands from an ended session (e.g. the `LeaveRoom` a
            // dropped channel sends) must not reach the server, and nobody awaits them.
            if let GroupBroadcast::Message { key, id, .. } = command {
                self.report_group_message_not_delivered(*key, *id, NotRelayed::SessionEnded);
            }
            return Ok(());
        }

        let ratchet = self
            .get_virtual_connection_crypto(C2S_IDENTITY_CID)
            .ok_or_else(|| error!(ErrorCode::StateC2sNotLoaded))?
            .get_ratchet(None)
            .unwrap();
        let security_level = self
            .session_security_settings
            .map(|r| r.security_level)
            .unwrap();
        // Cloned (owned) so the `&self` borrow is released before the CGKA `&mut self` encryption below.
        let to_primary_stream = self.get_primary_stream().unwrap().clone();

        let timestamp = self.time_tracker.get_global_time_ns();

        // Owner-local hierarchy admin: Promote/Demote never leave the node as themselves — they produce
        // sealed `HierarchyAssign` (+ a `Commit` for demote) and return here.
        if let GroupBroadcast::Promote {
            key,
            target_cid,
            path,
        } = command
        {
            return self.outbound_promote(
                *key,
                *target_cid,
                path.clone(),
                &ratchet,
                ticket,
                timestamp,
                security_level,
                &to_primary_stream,
            );
        }
        if let GroupBroadcast::Demote { key, target_cid } = command {
            return self.outbound_demote(
                *key,
                *target_cid,
                &ratchet,
                ticket,
                timestamp,
                security_level,
                &to_primary_stream,
            );
        }

        // Rewrite the outbound command where needed: E2E-encrypt an application `Message`, or found the
        // owner's CGKA at `Create` and strip command paths from the relayed copy (zero-trust metadata).
        let replacement: Option<GroupBroadcast> = match command {
            GroupBroadcast::Message {
                sender,
                key,
                id,
                message,
            } => {
                let Some(cgka) = self.group_cgka.get_mut(key) else {
                    self.report_group_message_not_delivered(*key, *id, NotRelayed::NoGroupKey);
                    return Err(error!(ErrorCode::ProtoGroupCgkaNoState));
                };
                let ciphertext = cgka.encrypt_message(message.as_ref())?;
                Some(GroupBroadcast::Message {
                    sender: *sender,
                    key: *key,
                    id: *id,
                    message: citadel_types::crypto::SecBuffer::from(ciphertext),
                })
            }
            GroupBroadcast::Create {
                initial_invitees,
                options,
            } => {
                group_relay::server_honours_relay_options(options, self.adjacent_protocol_version)?;
                self.init_owner_cgka(options)?;
                if matches!(options.hierarchy, GroupHierarchyMode::Flat) {
                    None
                } else {
                    // The rank table (who holds which command path) stays owner-local. The relay
                    // is told only that the group IS a command hierarchy, and its read policy, so
                    // that it never holds such a group for a returning owner, who could re-found
                    // it only as flat (see `group_retention`).
                    let mut wire_options = options.clone();
                    wire_options.hierarchy = match &options.hierarchy {
                        GroupHierarchyMode::CommandHierarchy { read_policy, .. } => {
                            GroupHierarchyMode::CommandHierarchy {
                                read_policy: *read_policy,
                                ranks: Default::default(),
                            }
                        }
                        GroupHierarchyMode::Flat => GroupHierarchyMode::Flat,
                    };
                    Some(GroupBroadcast::Create {
                        initial_invitees: initial_invitees.clone(),
                        options: wire_options,
                    })
                }
            }
            _ => None,
        };
        let command = replacement.as_ref().unwrap_or(command);

        let packet = match command {
            GroupBroadcast::Create { .. }
            | GroupBroadcast::End { .. }
            | GroupBroadcast::Kick { .. }
            | GroupBroadcast::Message { .. }
            | GroupBroadcast::Add { .. }
            | GroupBroadcast::AcceptMembership { .. }
            | GroupBroadcast::DeclineMembership { .. }
            | GroupBroadcast::RequestJoin { .. }
            | GroupBroadcast::ListGroupsFor { .. }
            | GroupBroadcast::AwaitGroup { .. }
            | GroupBroadcast::EnableReplay { .. }
            | GroupBroadcast::LeaveRoom { .. } => {
                packet_crafter::peer_cmd::craft_group_message_packet(
                    &ratchet,
                    command,
                    ticket,
                    C2S_IDENTITY_CID,
                    timestamp,
                    security_level,
                )?
            }

            n => {
                return Err(error!(
                    ErrorCode::StateInvalidGroupBroadcastRequest,
                    format!("{:?}", &n)
                ));
            }
        };

        // Every return above drops the credit unwritten, which frees its place.
        if let Some(credit) = credit {
            credit.written();
        }
        #[cfg(feature = "localhost-testing")]
        if let GroupBroadcast::Message { sender, .. } = command {
            crate::test_hooks::group_message_written(*sender);
        }
        to_primary_stream
            .unbounded_send(packet)
            .map_err(|err| NetworkError::generic(err.to_string()))?;

        // Owner-side membership removal: a Kick also re-keys the group (post-compromise security), so
        // a kicked member cannot read future traffic. Emit a remove `Commit` per kicked member, sent
        // after the Kick itself so the relay drops them from the roster before fanning the Commit out.
        if let GroupBroadcast::Kick { key, kick_list } = command {
            for &cid in kick_list {
                let (removed, held) = match self.group_cgka.get_mut(key) {
                    Some(cgka) => {
                        let removed = cgka.remove_member_by_cid(cid)?;
                        // A held Welcome must reach its joiner before this Commit does.
                        let held = removed.as_ref().and_then(|_| cgka.joins.flush());
                        (removed, held)
                    }
                    None => (None, None),
                };
                if let Some(held) = held {
                    let crafter = group_commit_ack::Crafter {
                        ratchet: &ratchet,
                        timestamp,
                        security_level,
                    };
                    crafter.release_welcome(*key, held, &to_primary_stream)?;
                }
                if let Some((commit_bytes, epoch)) = removed {
                    let signal = GroupBroadcast::Commit {
                        key: *key,
                        epoch,
                        payload: commit_bytes,
                    };
                    let commit_packet = packet_crafter::peer_cmd::craft_group_message_packet(
                        &ratchet,
                        &signal,
                        ticket,
                        C2S_IDENTITY_CID,
                        timestamp,
                        security_level,
                    )?;
                    to_primary_stream
                        .unbounded_send(commit_packet)
                        .map_err(|err| NetworkError::generic(err.to_string()))?;
                }
            }
        }

        Ok(())
    }

    /// Tells the group channel of `key` that a message sent on it never left this node, with the
    /// same `MessageResponse` the server sends when it relays one to nobody.
    pub(crate) fn report_group_message_not_delivered(
        &self,
        key: MessageGroupKey,
        id: citadel_types::proto::GroupMessageId,
        reason: NotRelayed,
    ) {
        log::warn!(target: "citadel", "A group message for {key:?} was not sent ({reason:?}); reporting it to the sender");
        if let Some(tx) = self.group_channels.get(&key) {
            let refusal = GroupBroadcast::MessageResponse {
                key,
                id,
                position: None,
                delivery: GroupDelivery::NotRelayed(reason),
            };
            if let Err(err) = tx.unbounded_send(refusal.into()) {
                log::error!(target: "citadel", "Unable to report an undelivered group message for {key:?}: {err:?}");
            }
        }
    }

    /// Whether the application holds an open channel for `key`. A channel the application dropped
    /// is forgotten here: dropping a channel closes it on this node only, and the member stays in
    /// the group (leaving is `GroupChannel::leave`).
    pub(crate) fn has_open_group_channel(&mut self, key: MessageGroupKey) -> bool {
        if self
            .group_channels
            .get(&key)
            .is_some_and(|tx| tx.is_closed())
        {
            let _ = self.group_channels.remove(&key);
        }
        self.group_channels.contains_key(&key)
    }

    pub(crate) fn setup_group_channel_endpoints<T: PlatformOps>(
        &mut self,
        key: MessageGroupKey,
        ticket: Ticket,
        session: &CitadelSession<R, T>,
        owner: u64,
    ) -> Result<GroupChannel, NetworkError> {
        let (tx, rx) = unbounded();
        let session_cid = self
            .cnac
            .as_ref()
            .map(|r| r.get_cid())
            .ok_or_else(|| error!(ErrorCode::StateCnacNotLoaded))?;

        if self.has_open_group_channel(key) {
            return Err(error!(ErrorCode::StateGroupChannelExists));
        }

        let _ = self.group_channels.insert(key, tx);
        let owner = self.open_group_owner(key, owner);
        let order = self.group_order_view(key);

        let (to_session_tx, to_session_rx) =
            crate::proto::outbound_sender::channel(MAX_OUTGOING_UNPROCESSED_REQUESTS);

        let v_conn_type = VirtualConnectionType::LocalGroupServer { session_cid };

        CitadelSession::spawn_message_sender_function(
            session.clone(),
            v_conn_type,
            to_session_rx,
            crate::proto::session_unsent::Feed::HeldByCaller,
        );

        let to_session = crate::proto::peer::group_channel::ToSession {
            tx: to_session_tx,
            window: session.group_send_window.clone(),
        };
        Ok(GroupChannel::new(
            to_session,
            key,
            ticket,
            session_cid,
            owner,
            order,
            rx,
        ))
    }
}
