//! One frame read from a primary stream, handled: `CitadelSession::execute_inbound_stream` runs
//! [`handle_frame`] for each, up to its concurrency limit, in a `FuturesUnordered`.
//!
//! Each frame's future is allocated and moved into that set, so its size is paid per frame. What
//! a frame needs from its stream is borrowed through one [`InboundContext`] rather than captured
//! piece by piece, and `process_raw_packet` boxes its rarely taken handlers, so the future stays
//! the size of the common path (`inbound_frame_tests` bounds it).

use crate::constants::HDP_HEADER_BYTE_LEN;
use crate::error::NetworkError;
use crate::proto::group_lane::Turn;
use crate::proto::misc::dual_rwlock::DualRwLock;
use crate::proto::misc::platform_ops::PlatformOps;
use crate::proto::node_result::NodeResult;
use crate::proto::outbound_sender::{OutboundPrimaryStreamSender, UnboundedSender};
use crate::proto::packet_processor::{self, PrimaryProcessorResult};
use crate::proto::session::{CitadelSession, SessionState, FINAL_REPLY_FLUSH_GRACE};
use crate::proto::traffic::meter::StreamMeter;
use bytes::BytesMut;
use citadel_crypt::ratchets::Ratchet;
use std::net::SocketAddr;

/// What every frame of one stream is handled with, borrowed for the stream's life.
pub(crate) struct InboundContext<'a, R: Ratchet, T: PlatformOps> {
    pub(crate) session: &'a CitadelSession<R, T>,
    pub(crate) meter: &'a StreamMeter,
    pub(crate) session_cid: &'a DualRwLock<Option<u64>>,
    pub(crate) remote_peer: SocketAddr,
    pub(crate) local_primary_port: u16,
    pub(crate) primary_stream: &'a OutboundPrimaryStreamSender,
    pub(crate) kernel_tx: &'a UnboundedSender<NodeResult<R>>,
    pub(crate) is_server: bool,
}

/// One frame, with what was decided about it in arrival order, as the reader yielded it.
pub(crate) struct InboundFrame {
    pub(crate) packet: BytesMut,
    /// Whether the header deobfuscated to a packet worth handling.
    pub(crate) deobfuscated: Result<bool, NetworkError>,
    /// Read after a reattach fenced this stream: neither counted nor handled.
    pub(crate) fenced: bool,
    /// The C2S journal's acknowledgement this frame makes due.
    pub(crate) ack: Option<u64>,
    /// The group lane's turn, for a group broadcast.
    pub(crate) turn: Option<Turn>,
}

pub(crate) async fn handle_frame<R: Ratchet, T: PlatformOps>(
    context: &InboundContext<'_, R, T>,
    frame: InboundFrame,
) -> std::io::Result<()> {
    let InboundFrame {
        packet,
        deobfuscated,
        fenced,
        ack,
        turn,
    } = frame;
    let session = context.session;
    if fenced {
        return Ok(());
    }
    if let Some(received) = ack {
        crate::proto::link::journal::ack::send(session, received);
    }
    log::trace!(
        "RECV Raw packet (header only | is_server: {}): {:?} | Len: {}",
        context.is_server,
        &packet.as_ref()[..HDP_HEADER_BYTE_LEN.min(packet.len())],
        packet.len()
    );
    if !deobfuscated.map_err(|err| std::io::Error::other(err.into_string()))? {
        return Ok(());
    }
    context.meter.received(&packet);

    let session_cid: Option<u64> = context.session_cid.get();
    let result = packet_processor::raw_primary_packet::process_raw_packet(
        session_cid,
        session,
        context.remote_peer,
        context.local_primary_port,
        packet,
        turn,
    )
    .await;

    // (Formerly slept 100ms here on a terminating result to mask a teardown↔reconnect race: a
    // peer's reconnect SYN could reach the server before the old session left its `sessions` map,
    // and the manager rejected it as "already connected". That is now fixed properly at the
    // source — the disconnect responder transitions to `Disconnecting` before replying FINAL (see
    // disconnect_packet.rs), so the reconnect deterministically takes the event-driven
    // wait-for-clean-drop path. No sleep needed.)
    evaluate_result(
        result,
        context.primary_stream,
        context.kernel_tx,
        session,
        session_cid,
    )
    .await
}

async fn evaluate_result<R: Ratchet, T: PlatformOps>(
    result: Result<PrimaryProcessorResult, NetworkError>,
    primary_stream: &OutboundPrimaryStreamSender,
    kernel_tx: &UnboundedSender<NodeResult<R>>,
    session: &CitadelSession<R, T>,
    cid_opt: Option<u64>,
) -> std::io::Result<()> {
    let mut session_closing_error: Option<String> = None;
    match result {
        Ok(PrimaryProcessorResult::ReplyToSender(packet)) => {
            CitadelSession::<R, T>::send_to_primary_stream_closure(
                primary_stream,
                kernel_tx,
                packet,
                None,
                cid_opt,
            )
            .map_err(|err| {
                std::io::Error::other(format!("Unable to ReplyToSender: {:?}", err.into_string()))
            })?;
        }

        Ok(PrimaryProcessorResult::EndSessionAndReplyToSender(packet, err)) => {
            // Set state to Disconnecting immediately so new connection attempts can wait
            session.state.set(SessionState::Disconnecting);
            session_closing_error = Some(err.to_string());
            // The reply must be on the socket before the reader ends, because ending it
            // drops the writer. Queued and left to yields and a sleep, it lost the race on
            // loaded runners and the peer saw a bare EOF instead of the refusal. The same
            // flush barrier as the disconnect responder's FINAL: acknowledged once the
            // writer has flushed, bounded for a peer that has stopped reading.
            if let Ok(sent) = citadel_io::time::timeout(
                FINAL_REPLY_FLUSH_GRACE,
                primary_stream.send_and_flush(packet),
            )
            .await
            {
                sent.map_err(|_| std::io::Error::other("Unable to send the final reply"))?;
            }
        }

        Err(reason) => {
            // Set state to Disconnecting immediately so new connection attempts can wait
            session.state.set(SessionState::Disconnecting);
            session_closing_error = Some(reason.to_string());
        }

        Ok(PrimaryProcessorResult::EndSession(reason)) => {
            // Set state to Disconnecting immediately so new connection attempts can wait
            session.state.set(SessionState::Disconnecting);
            session_closing_error = Some(reason.to_string());
        }

        Ok(PrimaryProcessorResult::Void) => {
            // this implies that the packet processor found no reason to return a message
        }
    }

    if let Some(err) = session_closing_error {
        log::error!(target: "citadel", "[PrimaryProcessor] session ending: {err:?} | Session end state: {:?}", session.state.get());
        Err(std::io::Error::other(err))
    } else {
        Ok(())
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
#[path = "session_inbound_frame_tests.rs"]
mod inbound_frame_tests;
