//! The two long-lived tasks behind every UDP subsystem: the inbound datagram listener and the
//! outbound sealer. Platform-independent (native sockets, QUIC datagrams, WebRTC DataChannels).

use crate::constants::{UDP_OUTBOUND_DRAIN_BATCH, UDP_OUTBOUND_MAX_QUEUED};
use crate::error::NetworkError;
use crate::proto::endpoint_crypto_accessor::EndpointCryptoAccessor;
use crate::proto::misc::datagram_backlog::{DatagramBacklog, SendsDatagrams};
use crate::proto::misc::platform_ops::PlatformOps;
use crate::proto::misc::udp_internal_interface::UdpStream;
use crate::proto::outbound_sender::{UdpQueueItem, UnboundedReceiver};
use crate::proto::packet_crafter::udp::craft_udp_packet;
use crate::proto::session::CitadelSession;
use bytes::Bytes;
use citadel_crypt::ratchets::Ratchet;
use citadel_io::tokio::sync::mpsc::error::TryRecvError;
use citadel_io::{error, ErrorCode};
use citadel_wire::udp_traversal::hole_punched_socket::TargettedSocketAddr;
use futures::{future::poll_fn, SinkExt, StreamExt};
use std::collections::VecDeque;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

pub(crate) async fn listen_udp_port<R: Ratchet, T: PlatformOps, S: UdpStream>(
    this: CitadelSession<R, T>,
    _hole_punched_addr_ip: std::net::IpAddr,
    local_port: u16,
    mut stream: S,
    peer_session_accessor: EndpointCryptoAccessor<R>,
) -> Result<(), NetworkError> {
    use crate::proto::packet::HdpPacket;

    while let Some(res) = stream.next().await {
        match res {
            Ok((packet, remote_peer)) => {
                log::trace!(target: "citadel", "Packet received on port {} has {} bytes (src: {:?})", local_port, packet.len(), remote_peer);
                let packet = HdpPacket::new_recv(packet, remote_peer, local_port);
                this.process_inbound_packet_udp(packet, &peer_session_accessor)?;
            }
            Err(err) => {
                log::warn!(target: "citadel", "UDP Stream error: {err:#?}");
                break;
            }
        }
    }

    log::trace!(target: "citadel", "Ending UDP Port listener on {local_port}");
    Ok(())
}

/// Outbound sealer. Wakes on the first queued payload, pulls everything immediately available
/// into a local queue capped at `UDP_OUTBOUND_MAX_QUEUED` (oldest dropped beyond that: real-time
/// data prefers fresh frames; `dropped` counts them), then seals `UDP_OUTBOUND_DRAIN_BATCH`
/// payloads per crypto-state borrow, feeds each datagram to the sink and flushes once per batch.
/// While the sink has no room, arrivals go on joining that queue, under the same cap.
/// A per-datagram failure (oversized, unsupported level) is logged and skipped; only a dead
/// sink or a closed receiver ends the task.
pub(crate) async fn udp_outbound_sender<
    R: Ratchet,
    S: SinkExt<Bytes, Error = NetworkError> + Unpin,
>(
    receiver: UnboundedReceiver<UdpQueueItem>,
    hole_punched_addr: TargettedSocketAddr,
    mut sink: S,
    peer_session_accessor: EndpointCryptoAccessor<R>,
    dropped: Arc<AtomicU64>,
    backlog: Arc<DatagramBacklog>,
) -> Result<(), NetworkError> {
    let sends = SendsDatagrams(backlog);
    let target_cid = peer_session_accessor.get_target_cid();
    let send_addr = hole_punched_addr.send_address;
    let mut pending = Pending {
        queue: VecDeque::with_capacity(UDP_OUTBOUND_DRAIN_BATCH),
        dropped,
        backlog: sends.0.clone(),
    };
    let mut sealed: Vec<Bytes> = Vec::with_capacity(UDP_OUTBOUND_DRAIN_BATCH);
    let mut incoming = Incoming(Some(receiver));

    loop {
        if pending.queue.is_empty() {
            match incoming.next().await {
                Some(first) => pending.push(first),
                None => break,
            }
        }
        incoming.take_available(&mut pending);

        let take = pending.queue.len().min(UDP_OUTBOUND_DRAIN_BATCH);
        peer_session_accessor.borrow_hr(None, |hr, _| {
            for (cmd_aux, level, payload) in pending.queue.drain(..take) {
                match craft_udp_packet(hr, cmd_aux, payload, target_cid, level) {
                    Ok(packet) => sealed.push(packet.freeze()),
                    Err(err) => {
                        log::warn!(target: "citadel", "Dropping UDP payload: {err}");
                        sends.0.done(1);
                    }
                }
            }
        })?;

        for packet in sealed.drain(..) {
            log::trace!(target: "citadel", "About to send packet w/len {} | Dest: {:?}", packet.len(), send_addr);
            let ready = incoming.while_(poll_fn(|cx| sink.poll_ready_unpin(cx)), &mut pending);
            let sent = ready.await.and_then(|()| sink.start_send_unpin(packet));
            sends.0.done(1);
            skip_unsendable(sent)?;
        }
        let flushed = incoming.while_(poll_fn(|cx| sink.poll_flush_unpin(cx)), &mut pending);
        skip_unsendable(flushed.await)?;
    }

    log::trace!(target: "citadel", "Outbound wave sender ending");
    Ok(())
}

/// Payloads not sealed yet: at most `UDP_OUTBOUND_MAX_QUEUED`, the oldest dropped beyond that.
struct Pending {
    queue: VecDeque<UdpQueueItem>,
    dropped: Arc<AtomicU64>,
    backlog: Arc<DatagramBacklog>,
}

impl Pending {
    fn push(&mut self, item: UdpQueueItem) {
        self.queue.push_back(item);
        if self.queue.len() > UDP_OUTBOUND_MAX_QUEUED {
            self.queue.pop_front();
            self.backlog.done(1);
            // Logged once per time the queue fills: a stalled link would fill the log too.
            if self
                .dropped
                .fetch_add(1, Ordering::Relaxed)
                .is_multiple_of(UDP_OUTBOUND_MAX_QUEUED as u64)
            {
                log::warn!(target: "citadel", "UDP outbound queue over budget; dropping the oldest datagrams");
            }
        }
    }
}

/// The payloads still to come; `None` once their sender is gone.
struct Incoming(Option<UnboundedReceiver<UdpQueueItem>>);

impl Incoming {
    async fn next(&mut self) -> Option<UdpQueueItem> {
        let item = match &mut self.0 {
            Some(receiver) => receiver.recv().await,
            None => None,
        };
        if item.is_none() {
            self.0 = None;
        }
        item
    }

    fn take_available(&mut self, pending: &mut Pending) {
        while let Some(receiver) = &mut self.0 {
            match receiver.try_recv() {
                Ok(item) => pending.push(item),
                Err(TryRecvError::Empty) => return,
                Err(TryRecvError::Disconnected) => self.0 = None,
            }
        }
    }

    /// Waits for `sink`, putting what arrives meanwhile in `pending`.
    async fn while_<T>(&mut self, sink: impl Future<Output = T>, pending: &mut Pending) -> T {
        let mut sink = std::pin::pin!(sink);
        loop {
            let open = self.0.is_some();
            citadel_io::tokio::select! {
                biased;
                done = &mut sink => return done,
                Some(item) = self.next(), if open => pending.push(item),
            }
        }
    }
}

/// A datagram that does not fit is left out; any other failure is the sink's end.
fn skip_unsendable(sent: Result<(), NetworkError>) -> Result<(), NetworkError> {
    match sent {
        Err(err) if err.code() == ErrorCode::UdpDatagramTooLarge => {
            log::warn!(target: "citadel", "Dropping UDP datagram: {err}");
            Ok(())
        }
        Err(_) => Err(error!(ErrorCode::UdpSinkRecvFailed)),
        Ok(()) => Ok(()),
    }
}

#[cfg(test)]
#[path = "udp_session_tasks_tests.rs"]
mod tests;
