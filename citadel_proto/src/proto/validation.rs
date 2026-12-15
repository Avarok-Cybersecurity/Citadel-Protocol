//! # Citadel Protocol Packet Validation
//!
//! This module provides packet validation functionality for the Citadel Protocol.
//! It ensures packet integrity, authenticity, and proper formatting across different
//! packet types and protocol stages.
//!
//! ## Features
//!
//! - **Connection Validation**: Validates connection establishment packets
//! - **Group Packet Validation**: Validates group messaging and file transfer packets
//! - **Registration Validation**: Validates user registration process packets
//! - **AEAD Validation**: Ensures packet integrity using AEAD cryptography
//! - **Header Validation**: Validates packet headers and structure
//! - **Drill Update Validation**: Validates key rotation packets
//! - **File Transfer Validation**: Validates file transfer protocol packets
//!
//! ## Important Notes
//!
//! - All validation functions are security-critical
//! - Failed validation results in packet rejection
//! - Uses AEAD for packet integrity verification
//! - Implements zero-copy validation where possible
//! - Maintains protocol state consistency
//!
//! ## Related Components
//!
//! - [`packet`]: Core packet structure definitions
//! - [`packet_crafter`]: Packet creation functionality
//! - [`state_container`]: Protocol state management
//! - [`session`]: Session management
//! - [`crypto`]: Cryptographic operations
//!
pub(crate) mod do_connect {
    use crate::proto::packet_crafter::do_connect::DoConnectFinalStatusPacket;
    use citadel_user::serialization::SyncIO;

    pub(crate) fn validate_final_status_packet(
        payload: &[u8],
    ) -> Option<DoConnectFinalStatusPacket<'_>> {
        DoConnectFinalStatusPacket::deserialize_from_vector(payload).ok()
    }
}

pub(crate) mod group {
    use std::ops::RangeInclusive;

    use bytes::{Bytes, BytesMut};

    use citadel_crypt::scramble::crypt_splitter::GroupReceiverConfig;

    use crate::proto::session::UserMessage;
    use crate::proto::state_container::VirtualTargetType;
    use citadel_crypt::messaging::MessengerLayerOrderedMessage;
    use citadel_crypt::ratchets::ratchet_manager::RatchetMessage;
    use citadel_crypt::ratchets::Ratchet;
    use citadel_types::crypto::SecurityLevel;
    use citadel_types::proto::ObjectId;
    use citadel_user::serialization::SyncIO;
    use serde::{Deserialize, Serialize};

    /// First-pass validation. Ensures header integrity through AAD-services in AES-GCM
    pub(crate) fn validate<'a, 'b: 'a, R: Ratchet>(
        ratchet: &R,
        security_level: SecurityLevel,
        header: &'b [u8],
        mut payload: BytesMut,
    ) -> Option<Bytes> {
        ratchet
            .validate_message_packet_in_place_split(Some(security_level), header, &mut payload)
            .ok()?;
        Some(payload.freeze())
    }

    #[derive(Serialize, Deserialize)]
    pub(crate) enum GroupHeader {
        Standard(GroupReceiverConfig, VirtualTargetType),
        Ratchet(
            RatchetMessage<MessengerLayerOrderedMessage<UserMessage>>,
            ObjectId,
        ),
    }

    pub(crate) fn validate_header(payload: &BytesMut) -> Option<GroupHeader> {
        let mut group_header = GroupHeader::deserialize_from_vector(payload).ok()?;
        if let GroupHeader::Standard(group_receiver_config, _) = &mut group_header {
            // Reject configs that are internally inconsistent or would drive an out-of-proportion
            // receiver-side allocation (memory-exhaustion DoS). This bounds every allocation field
            // (wave_count, packets_needed, max_payload_size, max_packets_per_wave), not just
            // plaintext_length, which is the only field the legacy check covered.
            if let Err(err) = group_receiver_config.validate() {
                log::error!(target: "citadel", "The provided GroupReceiverConfiguration was rejected: {err:?}. Dropping ...");
                return None;
            }
        }

        Some(group_header)
    }

    #[derive(Serialize, Deserialize)]
    #[allow(variant_size_differences)]
    pub enum GroupHeaderAck {
        ReadyToReceive {
            fast_msg: bool,
            initial_window: Option<RangeInclusive<u32>>,
            object_id: ObjectId,
        },
        NotReady {
            fast_msg: bool,
            object_id: ObjectId,
        },
    }

    /// Returns None if the packet is invalid. Returns Some(is_ready_to_accept) if the packet is valid
    pub(crate) fn validate_header_ack(payload: &[u8]) -> Option<GroupHeaderAck> {
        GroupHeaderAck::deserialize_from_vector(payload).ok()
    }

    #[derive(Serialize, Deserialize)]
    pub struct WaveAck {
        pub(crate) range: Option<RangeInclusive<u32>>,
    }

    /// Will return Ok(_) if valid. Will return Ok(Some(_)) if the window is complete, or Ok(None) if just a simple ack
    pub(crate) fn validate_wave_ack(payload: &[u8]) -> Option<WaveAck> {
        WaveAck::deserialize_from_vector(payload).ok()
    }
}

pub(crate) mod do_register {
    use std::net::SocketAddr;
    use zerocopy::Ref;

    use crate::proto::packet::HdpHeader;
    use crate::proto::packet_crafter::do_register::{DoRegisterStage0, DoRegisterStage2Packet};
    use bytes::BytesMut;
    use citadel_crypt::endpoint_crypto_container::EndpointRatchetConstructor;
    use citadel_crypt::ratchets::Ratchet;
    use citadel_user::prelude::ConnectionInfo;
    use citadel_user::serialization::SyncIO;

    pub(crate) fn validate_stage0<R: Ratchet>(
        payload: &[u8],
    ) -> Option<(
        <R::Constructor as EndpointRatchetConstructor<R>>::AliceToBobWireTransfer,
        bool,
    )> {
        DoRegisterStage0::<R>::deserialize_from_vector(payload)
            .ok()
            .map(|r| (r.transfer, r.passwordless))
    }

    /// Returns the decrypted username, password, and full name
    pub(crate) fn validate_stage2<R: Ratchet>(
        ratchet: &R,
        header: &Ref<&[u8], HdpHeader>,
        payload: BytesMut,
        peer_addr: SocketAddr,
    ) -> Option<(DoRegisterStage2Packet, ConnectionInfo)> {
        let (_, plaintext_bytes) = super::aead::validate_custom(ratchet, &header.bytes(), payload)?;
        let packet = DoRegisterStage2Packet::deserialize_from_vector(&plaintext_bytes[..]).ok()?;

        //let proposed_credentials = ProposedCredentials::new_from_hashed(full_name, username, SecVec::new(password.to_vec()), nonce);
        let adjacent_addr = ConnectionInfo { addr: peer_addr };
        Some((packet, adjacent_addr))
    }

    /// Returns the decrypted Toolset text, as well as the welcome message
    pub(crate) fn validate_success<R: Ratchet>(
        ratchet: &R,
        header: &Ref<&[u8], HdpHeader>,
        payload: BytesMut,
        remote_addr: SocketAddr,
    ) -> Option<(Vec<u8>, ConnectionInfo)> {
        let (_, payload) = super::aead::validate_custom(ratchet, &header.bytes(), payload)?;
        let adjacent_addr = ConnectionInfo { addr: remote_addr };
        Some((payload.to_vec(), adjacent_addr))
    }

    /// Returns the error message
    pub(crate) fn validate_failure(
        _header: &Ref<&[u8], HdpHeader>,
        payload: &[u8],
    ) -> Option<Vec<u8>> {
        // no encryption used for this type
        Some(payload.to_vec())
    }
}

pub(crate) mod pre_connect {
    use citadel_crypt::endpoint_crypto_container::{
        AssociatedSecurityLevel, EndpointRatchetConstructor,
    };
    use citadel_crypt::toolset::Toolset;
    use citadel_user::client_account::ClientNetworkAccount;
    use citadel_wire::hypernode_type::NodeType;

    use crate::error::NetworkError;
    use crate::proto::packet::HdpPacket;
    use crate::proto::packet_crafter::pre_connect::{PreConnectStage0, SynPacket};
    use crate::proto::packet_processor::includes::packet_crafter::pre_connect::SynAckPacket;
    use citadel_crypt::ratchets::Ratchet;
    use citadel_io::{error, ErrorCode};
    use citadel_types::crypto::PreSharedKey;
    use citadel_types::proto::ConnectMode;
    use citadel_types::proto::SessionSecuritySettings;
    use citadel_types::proto::UdpMode;
    use citadel_user::device_cert::DeviceId;
    use citadel_user::prelude::ConnectProtocol;
    use citadel_user::serialization::SyncIO;
    use citadel_wire::nat_identification::NatType;

    pub(crate) type SynValidationResult<R, BobToAliceTransfer> = (
        R,
        BobToAliceTransfer,
        SessionSecuritySettings,
        ConnectProtocol,
        UdpMode,
        i64,
        NatType,
        R,
        ConnectMode,
        Option<DeviceId>,
    );

    /// Validates a SYN WITHOUT touching the account's session crypto.
    ///
    /// That state is shared with any session the server already holds for this
    /// account, and a SYN proves only possession of the static device key — which
    /// a recorded SYN replays, since the anti-replay window is reset right here.
    /// Installing the new toolset is therefore left to connect STAGE0, after the
    /// credentials are verified: see `connect_packet.rs`.
    pub(crate) fn validate_syn<R: Ratchet>(
        cnac: &ClientNetworkAccount<R, R>,
        packet: HdpPacket,
        session_password: &PreSharedKey,
    ) -> Result<
        SynValidationResult<
            R,
            <R::Constructor as EndpointRatchetConstructor<R>>::BobToAliceWireTransfer,
        >,
        NetworkError,
    > {
        // Reset the static auxiliary ratchet's anti-replay container. This MUST happen before
        // validating the SYN: a legitimate reconnect reuses low packet IDs (starting at 0), so
        // validating against the previous connection's anti-replay window would reject it. Only
        // the anti-replay state is reset — not the session crypto's rekey/group counters, which a
        // live session of this account is using.
        let (header, payload, _, _) = packet.decompose();
        // After this point, we validate that the other end had the right static symmetric key.
        // This proves device identity, though not necessarily account identity. An account with
        // enrolled devices has one key per device, and the SYN names none: each is tried.
        let (device, static_auxiliary_ratchet, (header, payload)) = syn_bundles(cnac)
            .into_iter()
            .find_map(|(device, ratchet)| {
                ratchet.reset_ara();
                let level = log::Level::Debug;
                let opened =
                    super::aead::validate_custom_trying(&ratchet, &header, payload.clone(), level)?;
                Some((device, ratchet, opened))
            })
            .ok_or_else(|| error!(ErrorCode::ValidationInitialPacketFailed))?;

        let transfer = SynPacket::<R>::deserialize_from_vector(&payload)
            .map_err(|err| NetworkError::generic(err.into_string()))?;

        let session_security_settings = transfer.session_security_settings;
        let peer_only_connect_mode = transfer.peer_only_connect_protocol;
        let nat_type = transfer.nat_type;
        let udp_mode = transfer.udp_mode;
        let kat = transfer.keep_alive_timeout;
        let connect_mode = transfer.connect_mode;
        let _ = static_auxiliary_ratchet
            .verify_level(Some(transfer.session_security_settings.security_level))
            .map_err(|err| NetworkError::generic(err.into_string()))?;
        let opts = static_auxiliary_ratchet
            .get_next_constructor_opts()
            .into_iter()
            .take((transfer.session_security_settings.security_level.value() + 1) as usize)
            .collect();
        //let opts = ConstructorOpts::new_vec_init(transfer.transfer.params, (transfer.transfer.security_level.value() + 1) as usize).into_i;
        let mut bob_constructor = <R::Constructor as EndpointRatchetConstructor<R>>::new_bob(
            header.session_cid.get(),
            opts,
            transfer.transfer,
            session_password.as_ref(),
        )
        .ok_or_else(|| error!(ErrorCode::ValidationBobContainerFailed))?;
        let transfer = bob_constructor
            .stage0_bob()
            .ok_or_else(|| error!(ErrorCode::ValidationStage0BobFailed))?;
        let new_ratchet = bob_constructor
            .finish()
            .ok_or_else(|| error!(ErrorCode::ValidationBobConstructorFinishFailed))?;
        let _ = new_ratchet
            .verify_level(transfer.security_level().into())
            .map_err(|err| NetworkError::generic(err.into_string()))?;
        Ok((
            static_auxiliary_ratchet,
            transfer,
            session_security_settings,
            peer_only_connect_mode,
            udp_mode,
            kat,
            nat_type,
            new_ratchet,
            connect_mode,
            device,
        ))
    }

    /// The bundles a SYN for `cnac` may be sealed under: each enrolled device's, or the
    /// account's one bundle while it has no enrolled devices.
    fn syn_bundles<R: Ratchet>(cnac: &ClientNetworkAccount<R, R>) -> Vec<(Option<DeviceId>, R)> {
        match cnac.devices().syn_candidates() {
            Some(devices) => devices
                .into_iter()
                .map(|(device, ratchet)| (Some(device), ratchet))
                .collect(),
            None => vec![(None, cnac.get_static_auxiliary_ratchet())],
        }
    }

    /// This returns an error if the packet is maliciously invalid (e.g., due to a false packet)
    /// This returns Ok(true) if the system was already synchronized, or Ok(false) if the system needed to synchronize toolsets
    pub fn validate_syn_ack<R: Ratchet>(
        session_password: &PreSharedKey,
        cnac: &ClientNetworkAccount<R, R>,
        mut alice_constructor: R::Constructor,
        packet: HdpPacket,
    ) -> Option<(R, NatType)> {
        let static_auxiliary_ratchet = cnac.get_static_auxiliary_ratchet();
        let (header, payload, _, _) = packet.decompose();
        let (_, payload) =
            super::aead::validate_custom(&static_auxiliary_ratchet, &header, payload)?;
        let packet = SynAckPacket::<R>::deserialize_from_vector(&payload).ok()?;

        let lvl = packet.transfer.security_level();
        log::trace!(target: "citadel", "Session security level based-on returned transfer: {lvl:?}");
        if let Err(err) = alice_constructor.stage1_alice(packet.transfer, session_password.as_ref())
        {
            log::error!(target: "citadel", "Error on stage1_alice: {err:?}");
            return None;
        }

        let new_ratchet = alice_constructor.finish()?;
        let _ = new_ratchet.verify_level(lvl.into()).ok()?;
        let toolset = Toolset::from((static_auxiliary_ratchet, new_ratchet.clone()));
        cnac.on_session_init(toolset);
        Some((new_ratchet, packet.nat_type))
    }

    // Returns the adjacent node type, wave ports, and external IP. Serverside, we do not update the CNAC's toolset until this point
    // because we want to make sure the client passes the challenge
    pub fn validate_stage0<R: Ratchet>(ratchet: &R, packet: HdpPacket) -> Option<NodeType> {
        let (header, payload, _, _) = packet.decompose();
        let (_header, payload) = super::aead::validate_custom(ratchet, &header, payload)?;
        let packet = PreConnectStage0::deserialize_from_vector(&payload).ok()?;
        Some(packet.node_type)
    }
}

pub(crate) mod file {
    use crate::proto::packet::HdpHeader;
    use crate::proto::packet_crafter::file::{
        FileHeaderAckPacket, FileHeaderPacket, FileTransferErrorPacket, ReVFSAckPacket,
        ReVFSDeletePacket, ReVFSPullAckPacket, ReVFSPullPacket,
    };
    use crate::proto::packet_processor::includes::Ref;
    use citadel_user::serialization::SyncIO;

    pub fn validate_file_header(
        _header: &Ref<&[u8], HdpHeader>,
        payload: &[u8],
    ) -> Option<FileHeaderPacket> {
        FileHeaderPacket::deserialize_from_vector(payload).ok()
    }

    pub fn validate_file_error(
        _header: &Ref<&[u8], HdpHeader>,
        payload: &[u8],
    ) -> Option<FileTransferErrorPacket> {
        FileTransferErrorPacket::deserialize_from_vector(payload).ok()
    }

    /// return Some(success, object_id) if valid, or None if invalid
    pub fn validate_file_header_ack(
        _header: &Ref<&[u8], HdpHeader>,
        payload: &[u8],
    ) -> Option<FileHeaderAckPacket> {
        FileHeaderAckPacket::deserialize_from_vector(payload).ok()
    }

    pub fn validate_revfs_delete(
        _header: &Ref<&[u8], HdpHeader>,
        payload: &[u8],
    ) -> Option<ReVFSDeletePacket> {
        ReVFSDeletePacket::deserialize_from_vector(payload).ok()
    }

    pub fn validate_revfs_pull(
        _header: &Ref<&[u8], HdpHeader>,
        payload: &[u8],
    ) -> Option<ReVFSPullPacket> {
        ReVFSPullPacket::deserialize_from_vector(payload).ok()
    }

    pub fn validate_revfs_ack(
        _header: &Ref<&[u8], HdpHeader>,
        payload: &[u8],
    ) -> Option<ReVFSAckPacket> {
        ReVFSAckPacket::deserialize_from_vector(payload).ok()
    }

    pub fn validate_revfs_pull_ack(
        _header: &Ref<&[u8], HdpHeader>,
        payload: &[u8],
    ) -> Option<ReVFSPullAckPacket> {
        ReVFSPullAckPacket::deserialize_from_vector(payload).ok()
    }
}

pub(crate) mod aead {
    use bytes::{Bytes, BytesMut};
    use zerocopy::Ref;

    use crate::proto::packet::HdpHeader;
    use citadel_crypt::ratchets::Ratchet;

    pub(crate) type AeadValidationResult<'a, R> = (Ref<&'a [u8], HdpHeader>, Bytes, R);

    /// First-pass validation. Ensures header integrity through AAD-services in AES-GCM or chacha-poly
    pub(crate) fn validate<'a, 'b: 'a, H: AsRef<[u8]> + 'b, R: Ratchet>(
        proper_hr: R,
        header: &'b H,
        mut payload: BytesMut,
    ) -> Option<AeadValidationResult<'b, R>> {
        let header_bytes = header.as_ref();
        let header = Ref::new(header_bytes)? as Ref<&[u8], HdpHeader>;
        proper_hr
            .validate_message_packet_in_place_split(
                Some(header.security_level.into()),
                header_bytes,
                &mut payload,
            )
            .ok()?;
        Some((header, payload.freeze(), proper_hr))
    }

    /// First-pass validation. Ensures header integrity through AAD-services in AES-GCM
    pub(crate) fn validate_custom<'a, 'b: 'a, H: AsRef<[u8]> + 'b, R: Ratchet>(
        ratchet: &R,
        header: &'b H,
        payload: BytesMut,
    ) -> Option<(Ref<&'a [u8], HdpHeader>, BytesMut)> {
        validate_custom_trying(ratchet, header, payload, log::Level::Error)
    }

    /// As [`validate_custom`], reporting a failure at `level`: a SYN tried against each of an
    /// account's devices fails against all but one in the ordinary course.
    pub(crate) fn validate_custom_trying<'a, 'b: 'a, H: AsRef<[u8]> + 'b, R: Ratchet>(
        ratchet: &R,
        header: &'b H,
        mut payload: BytesMut,
        level: log::Level,
    ) -> Option<(Ref<&'a [u8], HdpHeader>, BytesMut)> {
        let header_bytes = header.as_ref();
        let header = Ref::new(header_bytes)? as Ref<&[u8], HdpHeader>;
        if let Err(err) = ratchet.validate_message_packet_in_place_split(
            Some(header.security_level.into()),
            header_bytes,
            &mut payload,
        ) {
            log::log!(target: "citadel", level, "AES-GCM stage failed: {:?}. Supplied Ratchet Version: {} | Expected Ratchet Version: {} | Header CID: {} | Target CID: {}\nPacket: {:?}\nPayload len: {}", err, ratchet.version(), header.entropy_bank_version.get(), header.session_cid.get(), header.target_cid.get(), header, payload.len());
            return None;
        }

        Some((header, payload))
    }
}
