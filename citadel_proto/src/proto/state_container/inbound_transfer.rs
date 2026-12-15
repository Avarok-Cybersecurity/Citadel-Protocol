//! Inbound group/file reception for [`StateContainerInner`]: group-header and
//! file-header intake plus per-wave payload reassembly.

use super::backend_feed::{backend_feed, store_while_feeding, BACKEND_QUEUE_GROUPS};
use super::inbound_group_bounds::MAX_INBOUND_GROUPS_PER_PEER;
use super::includes::*;
use citadel_io::{error, Dbg, ErrorCode};

impl<R: Ratchet> StateContainerInner<R> {
    /// Like the other functions in this file, ensure that verification is called before running this
    /// Returns the initial wave window
    #[allow(unused_results)]
    pub fn on_group_header_received(
        &mut self,
        header: &Ref<&[u8], HdpHeader>,
        group_receiver_config: GroupReceiverConfig,
        virtual_target: VirtualTargetType,
    ) -> Result<RangeInclusive<u32>, NetworkError> {
        log::trace!(target: "citadel", "GRC config: {group_receiver_config:?}");
        let object_id = group_receiver_config.object_id;
        let group_id = header.group.get();
        let ticket = header.context_info.get();
        // below, the target_cid in the key is where the packet came from. If it is a client, or a hyperlan conn, the implicated cid stays the same
        let peer_cid = header.session_cid.get();
        if self.inbound_groups_open_for(peer_cid) >= MAX_INBOUND_GROUPS_PER_PEER {
            return Err(error!(
                ErrorCode::InboundGroupLimitReached,
                peer_cid, MAX_INBOUND_GROUPS_PER_PEER
            ));
        }
        let inbound_group_key = GroupKey::new(peer_cid, group_id, object_id);
        if let dashmap::mapref::entry::Entry::Vacant(e) =
            self.inbound_groups.entry(inbound_group_key)
        {
            let receiver = GroupReceiver::new(
                group_receiver_config,
                WaveBinding::Bound,
                INDIVIDUAL_WAVE_TIMEOUT_MS,
                GROUP_TIMEOUT_MS,
            );
            let security_level = SecurityLevel::for_value(header.security_level as usize)
                .ok_or_else(|| {
                    error!(
                        ErrorCode::InboundInvalidSecurityLevel,
                        header.security_level
                    )
                })?;
            let mut receiver_container = GroupReceiverContainer::new(
                object_id,
                receiver,
                virtual_target,
                security_level,
                ticket.into(),
            );
            // check to see if we need to copy the last wave window
            let last_window_size = if object_id != ObjectId::zero() {
                // copy previous window
                let file_key = FileKey::new(object_id);
                if let Some(inbound_file_transfer) = self.inbound_files.get(&file_key) {
                    inbound_file_transfer.last_group_window_len
                } else {
                    return Err(error!(
                        ErrorCode::InboundGroupHeaderFileKeyMissing,
                        Dbg(file_key)
                    ));
                }
            } else {
                0
            };

            let wave_window = if last_window_size != 0 {
                // the last_window_size may not have an oversized length. take the min
                receiver_container.last_window_size = last_window_size;
                let waves_in_group = receiver_container.receiver.get_wave_count();
                // take waves_in_group - 1 because it needs to take into account the max inclusive boundary
                let max_idx =
                    std::cmp::min(last_window_size, waves_in_group.saturating_sub(1)) as u32;
                let min_idx = 0; // this is a new group; start at zero
                receiver_container.current_window = min_idx..=max_idx;
                min_idx..=max_idx
            } else {
                // if it was zero, not part of a file. Use the one proposed by the receiver container, by default
                receiver_container.current_window.clone()
            };

            e.insert(receiver_container);
            Ok(wave_window)
        } else {
            Err(error!(ErrorCode::InboundDuplicateGroupHeader, group_id))
        }
    }

    /// This creates an entry in the inbound_files hashmap
    #[allow(unused_results)]
    #[allow(clippy::too_many_arguments)]
    pub fn on_file_header_received(
        &mut self,
        header: &Ref<&[u8], HdpHeader>,
        virtual_target: VirtualTargetType,
        metadata_orig: VirtualObjectMetadata,
        pers: &PersistenceHandler<R, R>,
        state_container: StateContainer<R>,
        ratchet: R,
        pin_peer: u64,
        v_target_flipped: VirtualTargetType,
        preferred_primary_stream: OutboundPrimaryStreamSender,
        local_encryption_level: Option<SecurityLevel>,
    ) -> bool {
        let target_cid = v_target_flipped.get_target_cid();
        let session_cid = v_target_flipped.get_session_cid();
        let object_id = metadata_orig.object_id;

        let key = FileKey::new(object_id);
        let ticket = header.context_info.get().into();
        let is_revfs_pull = local_encryption_level.is_some();

        log::trace!(target: "citadel", "File header {session_cid}: {key:?} | revfs_pull: {is_revfs_pull}");

        if let dashmap::mapref::entry::Entry::Vacant(e) = self.inbound_files.entry(key) {
            // The transfer's acks leave on the stream its header ack does.
            let (to_backend, feeder, groups) =
                backend_feed(preferred_primary_stream.clone(), BACKEND_QUEUE_GROUPS);

            let security_level_rebound: SecurityLevel = header.security_level.into();
            let timestamp = self.time_tracker.get_global_time_ns();
            let pers = pers.clone();
            let metadata = metadata_orig.clone();
            let tt = self.time_tracker;
            let (reception_complete_tx, success_receiving_rx) =
                citadel_io::tokio::sync::oneshot::channel();
            let entry = InboundFileTransfer {
                last_group_finish_time: tt.get_global_time_ns(),
                last_group_window_len: 0,
                object_id,
                total_groups: metadata_orig.group_count,
                ticket,
                groups_rendered: 0,
                virtual_target,
                metadata: metadata.clone(),
                reception_complete_tx,
                to_backend,
                local_encryption_level,
                // Every later packet of the transfer, both ways, carries this version.
                ratchet_pin: self.transfer_pins.pin(pin_peer, ratchet.clone()),
            };

            let (start_recv_tx, start_recv_rx) = if !is_revfs_pull {
                let (tx, rx) = citadel_io::tokio::sync::oneshot::channel();
                (Some(tx), Some(rx))
            } else {
                (None, None)
            };

            e.insert(entry);
            let (handle, tx_status) = ObjectTransferHandler::new(
                target_cid,
                session_cid,
                metadata.clone(),
                ObjectTransferOrientation::Receiver { is_revfs_pull },
                start_recv_tx,
            );
            self.file_transfer_handles
                .insert(key, UnboundedSender(tx_status.clone()));
            // finally, alert the kernel (receiver)
            if let Err(err) = self
                .kernel_tx
                .unbounded_send(NodeResult::ObjectTransferHandle(ObjectTransferHandle {
                    ticket,
                    handle,
                    session_cid,
                }))
            {
                log::error!(target: "citadel", "Failed to send the ObjectTransferHandle to the kernel: {err:?}");
            }

            let is_server = self.is_server;
            // The final ack goes on the queue the application's teardown goes on. Once
            // `ReceptionComplete` is out, the application may drop its `PeerChannel`, whose
            // `Disconnect` leaves over C2S; queued on the direct stream instead, the ack raced
            // it, and a sender that handled the Disconnect first failed a stored transfer.
            // Queued here first, the server relays it ahead of the Disconnect, down the same
            // connection to the sender.
            let final_ack_stream = match virtual_target {
                VirtualConnectionType::LocalGroupPeer { .. } => self
                    .get_preferred_stream(C2S_IDENTITY_CID)
                    .cloned()
                    .unwrap_or_else(|| preferred_primary_stream.clone()),
                _ => preferred_primary_stream.clone(),
            };

            // Held weakly: the task can wait on the application for as long as it likes, and its
            // records belong to the session, which must be free to end meanwhile.
            let state_container = state_container.as_weak();
            let task = async move {
                log::debug!(target: "citadel", "File transfer initiated, awaiting acceptance ... | revfs_pull: {is_revfs_pull}");
                let res = if let Some(start_rx) = start_recv_rx {
                    start_rx.await
                } else {
                    Ok(true)
                };

                log::debug!(target: "citadel", "File transfer initiated! | revfs_pull: {is_revfs_pull}");

                let accepted = res.as_ref().map(|r| *r).unwrap_or(false);
                // first, send a rebound signal immediately to the sender
                // to ensure the sender knows if the user accepted or not
                let file_header_ack = packet_crafter::file::craft_file_header_ack_packet(
                    &ratchet,
                    accepted,
                    object_id,
                    target_cid,
                    ticket,
                    security_level_rebound,
                    v_target_flipped,
                    timestamp,
                    metadata_orig.transfer_type.clone(),
                );

                if let Err(err) = preferred_primary_stream.unbounded_send(file_header_ack) {
                    log::error!(target: "citadel", "Unable to send file_header_ack rebound signal; aborting: {err:?}");
                    return;
                }

                match res {
                    Ok(accepted) => {
                        if accepted {
                            // local user accepts the file transfer. Alert the adjacent end
                            // and get ready to begin streaming
                            let status = tx_status.clone();
                            let stored = match is_revfs_pull {
                                true => {
                                    pers.stream_pulled_object_to_backend(groups, &metadata, status)
                                }
                                false => pers.stream_object_to_backend(groups, &metadata, status),
                            };
                            let outcome = match store_while_feeding(stored, feeder).await {
                                Ok(()) => {
                                    // TODO: Consider adding a function that waits for the actual file size to be equal to the metadata plaintext length
                                    // in order to not allow the kernel logic to prematurely read the file contents while still syncing.
                                    log::info!(target: "citadel", "Successfully synced file to backend | revfs_pull: {is_revfs_pull} | is_server: {is_server}");
                                    success_receiving_rx.await.map_err(|_| {
                                        "An unknown error occurred while receiving file".to_string()
                                    })
                                }
                                Err(err) => {
                                    log::error!(target: "citadel", "Unable to sync file to backend: {err:?}");
                                    Err(err.into_string())
                                }
                            };

                            let status = match outcome {
                                Ok((header, waves_in_group)) => {
                                    // It acks every wave of the group, not just the last: the
                                    // other waves' acks left on the direct stream, and a sender
                                    // that handles the Disconnect before reading them would
                                    // otherwise still count the group unfinished.
                                    let wave_ack = packet_crafter::group::craft_wave_ack(
                                        &ratchet,
                                        object_id,
                                        get_resp_target_cid_from_header(&header),
                                        header.group.get(),
                                        header.wave_id.get(),
                                        tt.get_global_time_ns(),
                                        Some(0..=waves_in_group.saturating_sub(1)),
                                        header.security_level.into(),
                                    );

                                    match wave_ack {
                                        Ok(wave_ack) => {
                                            send_with_error_logging(&final_ack_stream, wave_ack)
                                        }
                                        Err(err) => {
                                            log::warn!(target: "citadel", "Unable to craft the final wave ack: {err}")
                                        }
                                    }

                                    ObjectTransferStatus::ReceptionComplete
                                }

                                Err(reason) => {
                                    // The sender finishes on the final wave ACK, which only a
                                    // stored object earns. Without this it is never told, and
                                    // waits for an ACK that will not come.
                                    let error_packet =
                                        packet_crafter::file::craft_file_error_packet(
                                            &ratchet,
                                            ticket,
                                            security_level_rebound,
                                            v_target_flipped,
                                            tt.get_global_time_ns(),
                                            reason.clone(),
                                            object_id,
                                        );
                                    match error_packet {
                                        Ok(error_packet) => send_with_error_logging(
                                            &preferred_primary_stream,
                                            error_packet,
                                        ),
                                        Err(err) => {
                                            log::warn!(target: "citadel", "Unable to craft the file error packet: {err}")
                                        }
                                    }
                                    if let Some(state_container) =
                                        StateContainer::upgrade_weak(&state_container)
                                    {
                                        let state_container = inner_state!(state_container);
                                        let _ = state_container.inbound_files.remove(&key);
                                        let _ = state_container.file_transfer_handles.remove(&key);
                                    }
                                    ObjectTransferStatus::Fail(reason)
                                }
                            };

                            if let Err(err) = tx_status.send(status) {
                                log::error!(target: "citadel", "Unable to send object transfer status to handle: {err:?}");
                            }
                        } else {
                            if let Err(err) = tx_status.send(ObjectTransferStatus::Fail(
                                "User did not accept file transfer".to_string(),
                            )) {
                                log::error!(target: "citadel", "Unable to send object transfer status to handle: {err:?}");
                            }
                            // user did not accept. cleanup local (DashMap removes need only a read lock)
                            log::warn!(target: "citadel", "User did not accept file transfer");
                            if let Some(state_container) =
                                StateContainer::upgrade_weak(&state_container)
                            {
                                let state_container = inner_state!(state_container);
                                let _ = state_container.inbound_files.remove(&key);
                                let _ = state_container.file_transfer_handles.remove(&key);
                            }
                        }
                    }

                    Err(err) => {
                        log::error!(target: "citadel", "Start_recv_rx failed: {err:?}");
                        let err_packet = packet_crafter::file::craft_file_header_ack_packet(
                            &ratchet,
                            false,
                            object_id,
                            target_cid,
                            ticket,
                            security_level_rebound,
                            virtual_target,
                            timestamp,
                            metadata_orig.transfer_type.clone(),
                        );
                        let _ = preferred_primary_stream.unbounded_send(err_packet);
                    }
                }
            };

            spawn!(task);
            true
        } else {
            log::error!(target: "citadel", "Duplicate file HEADER detected");
            false
        }
    }

    pub fn on_group_payload_received(
        &self,
        header: &HdpHeader,
        payload: Bytes,
        hr: &R,
    ) -> Result<PrimaryProcessorResult, (NetworkError, Ticket, ObjectId)> {
        let target_cid = header.session_cid.get();
        let group_id = header.group.get();
        let object_id = header.context_info.get().into();
        let group_key = GroupKey::new(target_cid, group_id, object_id);
        let ts = self.time_tracker.get_global_time_ns();

        // Phase 1: feed the wave into its group receiver under a SCOPED `inbound_groups` RefMut. The
        // RefMut is dropped at the end of this block — BEFORE any `inbound_groups.remove` below — so the
        // `DashMap` shard can't self-deadlock (remove needs the write lock the RefMut holds). Per-group
        // reassembly stays serialized: a concurrent payload for the same `group_key` blocks on this
        // `get_mut` until we release it.
        let (status, ticket, file_key) = {
            let mut grc = self.inbound_groups.get_mut(&group_key).ok_or_else(|| {
                (
                    error!(ErrorCode::InboundGroupKeyMissing, Dbg(group_key)),
                    Ticket(0),
                    0.into(),
                )
            })?;
            let ticket = grc.ticket;
            let file_key = FileKey::new(grc.object_id);

            let src = *payload.first().ok_or((
                error!(ErrorCode::InboundBadPayloadPacket0),
                ticket,
                object_id,
            ))?;
            let dest = *payload.get(1).ok_or((
                error!(ErrorCode::InboundBadPayloadPacket1),
                ticket,
                object_id,
            ))?;

            let true_sequence = citadel_crypt::packet_vector::generate_packet_coordinates_inv(
                header.wave_id.get(),
                src as u16,
                dest as u16,
                hr.get_scramble_pqc_and_entropy_bank().1,
            )
            .ok_or((
                error!(ErrorCode::InboundTrueSequenceUnavailable),
                ticket,
                object_id,
            ))?;

            let status = grc.receiver.on_packet_received(
                group_id,
                true_sequence,
                header.wave_id.get(),
                hr,
                &payload[2..],
            );
            (status, ticket, file_key)
        };

        let mut complete = false;
        let craft_wave_ack = || {
            packet_crafter::group::craft_wave_ack(
                hr,
                header.context_info.get().into(),
                get_resp_target_cid_from_header(header),
                header.group.get(),
                header.wave_id.get(),
                ts,
                None,
                header.security_level.into(),
            )
        };

        match status {
            GroupReceiverStatus::GROUP_COMPLETE(_last_wid) => {
                // `grc` is released above → safe to remove + finalize the group.
                let receiver = self
                    .inbound_groups
                    .remove(&group_key)
                    .ok_or_else(|| {
                        (
                            error!(ErrorCode::InboundGroupVanishedOnComplete, Dbg(group_key)),
                            ticket,
                            object_id,
                        )
                    })?
                    .1
                    .receiver;
                let waves_in_group = receiver.get_wave_count() as u32;
                let mut chunk = receiver.finalize();
                let bytes_in_group = chunk.len();

                // Snapshot the fields we need from the inbound-file entry, then release the `Ref` so the
                // `inbound_files.remove` below cannot self-deadlock. `to_backend` is cheap to clone.
                // Group ids are drawn from a per-session counter, so a session's second file does
                // not start at 0: completion is counted in groups rendered, not read off the id.
                let (
                    to_backend,
                    groups_rendered,
                    total_groups,
                    plaintext_length,
                    local_encryption_level,
                    last_group_finish_time,
                ) = {
                    let mut fc = self.inbound_files.get_mut(&file_key).ok_or_else(|| {
                        (
                            error!(ErrorCode::InboundFileKeyMissing, Dbg(file_key)),
                            ticket,
                            object_id,
                        )
                    })?;
                    fc.groups_rendered += 1;
                    (
                        fc.to_backend.clone(),
                        fc.groups_rendered,
                        fc.total_groups,
                        fc.metadata.plaintext_length,
                        fc.local_encryption_level,
                        fc.last_group_finish_time,
                    )
                };

                log::trace!(target: "citadel", "GROUP {} COMPLETE. Total groups: {} | Plaintext len: {} | Received plaintext len: {}", group_id, total_groups, plaintext_length, chunk.len());

                if let Some(local_encryption_level) = local_encryption_level {
                    // Groups arrive in order, one at a time, so this is the group's position.
                    let group_index = (groups_rendered - 1) as u64;
                    chunk = self
                        .open_revfs_group(object_id, group_index, local_encryption_level, chunk)
                        .map_err(|err| (err, ticket, object_id))?;
                }

                // The ack completing the group leaves once the group is with the backend; the
                // last group's, once the whole object is stored (`on_file_header_received`).
                let then_ack = if groups_rendered >= total_groups {
                    None
                } else {
                    Some(craft_wave_ack().map_err(|err| (err, ticket, object_id))?)
                };
                to_backend
                    .group(chunk, then_ack)
                    .map_err(|err| (err, ticket, object_id))?;

                if groups_rendered >= total_groups {
                    complete = true;
                    let file_container = self
                        .inbound_files
                        .remove(&file_key)
                        .ok_or_else(|| {
                            (
                                error!(ErrorCode::InboundFileVanishedOnComplete),
                                ticket,
                                object_id,
                            )
                        })?
                        .1;
                    // The final ack waits for this and for the backend to have stored the object,
                    // in the task `on_file_header_received` spawned; dropping the record above
                    // closes the feed, which tells the backend the last group is in.
                    file_container
                        .reception_complete_tx
                        .send((header.clone(), waves_in_group))
                        .map_err(|_| {
                            (
                                error!(ErrorCode::InboundReceptionCompleteSendFailed),
                                ticket,
                                object_id,
                            )
                        })?;
                } else {
                    let now = self.time_tracker.get_global_time_ns();
                    let elapsed_nanos = now.saturating_sub(last_group_finish_time) as f64;
                    let bytes_per_ns = bytes_in_group as f64 / elapsed_nanos; // unit: bytes/ns
                                                                              // convert bytes per period into MB/s
                    let mb_per_sec = bytes_per_ns * 1_000_000_000f64; // unit: bytes/sec
                    let mb_per_sec = mb_per_sec / 1_000_000f64; // unit: MB/sec
                                                                // Only use 2 decimals
                    let mb_per_sec = (mb_per_sec * 100.0).round() / 100.0;
                    log::trace!(target: "citadel", "Sending reception tick for group {} of {} | {} MB/s", group_id, total_groups, mb_per_sec);

                    // Write the timestamp back via a fresh scoped `get_mut` (no Ref held across a remove).
                    if let Some(mut fc) = self.inbound_files.get_mut(&file_key) {
                        fc.last_group_finish_time = now;
                    }
                    let status = ObjectTransferStatus::ReceptionTick(
                        groups_rendered - 1,
                        total_groups,
                        mb_per_sec as f32,
                    );
                    // sending the wave ack will complete the group on the initiator side. Tolerate a
                    // missing handle (progress channel torn down) — it must not fail reassembly.
                    if let Some(handle) = self.file_transfer_handles.get(&file_key) {
                        handle.unbounded_send(status).map_err(|err| {
                            (NetworkError::generic(err.to_string()), ticket, object_id)
                        })?;
                    }
                }
            }

            // common case
            GroupReceiverStatus::INSERT_SUCCESS => {}

            GroupReceiverStatus::WAVE_COMPLETE(..) => {
                // The sender's progress, which leaves behind any group of its file still on its
                // way to the backend.
                let wave_ack = craft_wave_ack().map_err(|err| (err, ticket, object_id))?;
                let to_backend = self
                    .inbound_files
                    .get(&file_key)
                    .map(|fc| fc.to_backend.clone());
                match to_backend {
                    Some(to_backend) => to_backend
                        .ack(wave_ack)
                        .map_err(|err| (err, ticket, object_id))?,
                    None => return Ok(PrimaryProcessorResult::ReplyToSender(wave_ack)),
                }
            }

            res => {
                log::error!(target: "citadel", "INVALID GroupReceiverStatus obtained: {res:?}")
            }
        }

        if complete {
            log::trace!(target: "citadel", "Finished receiving file {file_key:?}");
            let _ = self.inbound_files.remove(&file_key);
            let _ = self.file_transfer_handles.remove(&file_key);
        }

        Ok(PrimaryProcessorResult::Void)
    }
}
