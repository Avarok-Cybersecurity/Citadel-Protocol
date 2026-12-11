//! The protocol half of a peer connection: str0m's sans-I/O `Rtc`. No socket or clock is here.

use std::io;
use std::time::{Duration, Instant};

use str0m::change::{SdpAnswer, SdpOffer, SdpPendingOffer};
use str0m::channel::ChannelId;
use str0m::net::{Protocol, Receive, Transmit};
use str0m::{Candidate, Event, Input, Output, Rtc, RtcConfig};

use super::super::webrtc_types::{RtcChannelKind, RELIABLE_DATACHANNEL_LABEL};
use super::early::EarlyDtls;
use super::limits::{most_buffered, udp_channel, MAX_BUFFERED};
use super::paths::Arrived;
use super::route::Route;

/// How long the peer may be out of reach, on every path, before the connection is over: a phone
/// changing networks is back within it, and one that vanished would otherwise be waited for.
const LOST_PATIENCE: Duration = Duration::from_secs(15);

/// What the connection wants done next.
pub(super) enum Step {
    Send(Transmit),
    Opened(RtcChannelKind),
    Message(RtcChannelKind, Vec<u8>),
    Closed(RtcChannelKind),
    /// Nothing until the peer sends something or this moment comes.
    Wait(Instant),
    Ended,
}

pub(super) struct Connection {
    rtc: Rtc,
    reliable: Option<ChannelId>,
    unreliable: Option<ChannelId>,
    pub(super) route: Route,
    now: Instant,
    /// Since when no path to the peer has answered.
    lost: Option<Instant>,
    early: EarlyDtls,
}

pub(super) fn failed(what: &str, err: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("{what}: {err}"))
}

impl Connection {
    pub(super) fn new(candidates: Vec<Candidate>, now: Instant) -> Self {
        let mut rtc = RtcConfig::new()
            .clear_codecs()
            .set_sctp_max_buffered_amount(MAX_BUFFERED)
            .build(now);
        let mut route = Route::default();
        for candidate in candidates {
            route.offered(&candidate);
            rtc.add_local_candidate(candidate);
        }
        Self {
            rtc,
            reliable: None,
            unreliable: None,
            route,
            now,
            lost: None,
            early: EarlyDtls::default(),
        }
    }

    pub(super) fn offer(&mut self, unreliable: bool) -> io::Result<(String, SdpPendingOffer)> {
        let mut changes = self.rtc.sdp_api();
        self.reliable = Some(changes.add_channel(RELIABLE_DATACHANNEL_LABEL.into()));
        self.unreliable = unreliable.then(|| changes.add_channel_with_config(udp_channel()));
        let (offer, pending) = changes
            .apply()
            .ok_or_else(|| io::Error::other("the WebRTC offer has nothing in it"))?;
        Ok((offer.to_sdp_string(), pending))
    }

    pub(super) fn accept_offer(&mut self, sdp: &str, unreliable: bool) -> io::Result<String> {
        let offer = SdpOffer::from_sdp_string(sdp).map_err(|e| failed("the WebRTC offer", e))?;
        let answer = self
            .rtc
            .sdp_api()
            .accept_offer(offer)
            .map_err(|e| failed("the WebRTC offer", e))?;
        if unreliable {
            self.unreliable = Some(self.rtc.direct_api().create_data_channel(udp_channel()));
        }
        Ok(answer.to_sdp_string())
    }

    pub(super) fn accept_answer(&mut self, pending: SdpPendingOffer, sdp: &str) -> io::Result<()> {
        let answer = SdpAnswer::from_sdp_string(sdp).map_err(|e| failed("the WebRTC answer", e))?;
        self.rtc
            .sdp_api()
            .accept_answer(pending, answer)
            .map_err(|e| failed("the WebRTC answer", e))
    }

    /// Adds the peer's candidates. A browser hides its own addresses behind `.local` names this
    /// node cannot resolve; those are skipped, and its checks reveal it when they arrive.
    pub(super) fn add_remote(&mut self, candidates: &[Candidate]) {
        for candidate in candidates {
            self.route.learned(candidate);
            self.rtc.add_remote_candidate(candidate.clone());
        }
    }

    /// Anything can reach an open port; what does not parse, or is not this peer's, is dropped.
    pub(super) fn receive(&mut self, now: Instant, datagram: Arrived) {
        self.now = now;
        if self.is_peers(&datagram) {
            self.handle(&datagram);
        } else if !self.rtc.is_connected() {
            self.early.hold(datagram);
        }
    }

    fn input<'a>(&self, datagram: &'a Arrived) -> Option<Input<'a>> {
        let receive = Receive {
            proto: Protocol::Udp,
            source: datagram.from,
            destination: datagram.to,
            contents: datagram.bytes.as_slice().try_into().ok()?,
        };
        Some(Input::Receive(self.now, receive))
    }

    fn is_peers(&self, datagram: &Arrived) -> bool {
        self.input(datagram)
            .is_some_and(|input| self.rtc.accepts(&input))
    }

    fn handle(&mut self, datagram: &Arrived) {
        let Some(input) = self.input(datagram) else {
            return;
        };
        if let Err(err) = self.rtc.handle_input(input) {
            log::warn!(target: "citadel", "[WebRTC] a datagram from {} was refused: {err}", datagram.from);
        }
    }

    /// Handles a message that came before its sender was known to be the peer, if it now is.
    fn handle_early(&mut self) -> bool {
        if self.rtc.is_connected() {
            self.early.forget();
            return false;
        }
        let mut early = std::mem::take(&mut self.early);
        let found = early.take(|datagram| self.is_peers(datagram));
        self.early = early;
        found.inspect(|datagram| self.handle(datagram)).is_some()
    }

    pub(super) fn tick(&mut self, now: Instant) -> io::Result<()> {
        self.now = now;
        self.rtc
            .handle_input(Input::Timeout(now))
            .map_err(|e| failed("the WebRTC connection", e))
    }

    fn id(&self, kind: RtcChannelKind) -> Option<ChannelId> {
        match kind {
            RtcChannelKind::Reliable => self.reliable,
            RtcChannelKind::Unreliable => self.unreliable,
        }
    }

    fn kind(&self, id: ChannelId) -> Option<RtcChannelKind> {
        [RtcChannelKind::Reliable, RtcChannelKind::Unreliable]
            .into_iter()
            .find(|kind| self.id(*kind) == Some(id))
    }

    /// Queues one message; `false` when the channel holds as much as it should already.
    pub(super) fn send(&mut self, kind: RtcChannelKind, message: &[u8]) -> io::Result<bool> {
        let mut channel = self
            .id(kind)
            .and_then(|id| self.rtc.channel(id))
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "the channel is closed"))?;
        if channel.buffered_amount() + message.len() > most_buffered(kind) {
            return Ok(false);
        }
        channel
            .write(true, message)
            .map_err(|e| failed("the WebRTC channel", e))
    }

    /// Whether the peer has acknowledged all the reliable channel was given.
    pub(super) fn delivered(&mut self) -> bool {
        self.reliable
            .and_then(|id| self.rtc.channel(id))
            .is_none_or(|mut channel| channel.buffered_amount() == 0)
    }

    /// Tells the peer this side is done, so it sees its channels close instead of going silent.
    pub(super) fn close(&mut self) {
        if let Err(err) = self.rtc.close() {
            log::debug!(target: "citadel", "[WebRTC] closing: {err}");
        }
    }

    pub(super) fn poll(&mut self) -> io::Result<Step> {
        loop {
            let given_up = |at| self.now.duration_since(at) > LOST_PATIENCE;
            if !self.rtc.is_alive() || self.lost.is_some_and(given_up) {
                return Ok(Step::Ended);
            }
            let output = self
                .rtc
                .poll_output()
                .map_err(|e| failed("the WebRTC connection", e))?;
            match output {
                Output::Timeout(_) if self.handle_early() => {}
                Output::Timeout(at) => return Ok(Step::Wait(at)),
                Output::Transmit(transmit) => {
                    self.route.sent(&transmit);
                    return Ok(Step::Send(transmit));
                }
                Output::Event(Event::ChannelOpen(id, label)) => {
                    if self.reliable.is_none() && label == RELIABLE_DATACHANNEL_LABEL {
                        self.reliable = Some(id);
                    }
                    if let Some(kind) = self.kind(id) {
                        return Ok(Step::Opened(kind));
                    }
                }
                Output::Event(Event::ChannelData(data)) => {
                    if let Some(kind) = self.kind(data.id) {
                        return Ok(Step::Message(kind, data.data));
                    }
                }
                Output::Event(Event::ChannelClose(id)) => {
                    if let Some(kind) = self.kind(id) {
                        return Ok(Step::Closed(kind));
                    }
                }
                Output::Event(Event::IceConnectionStateChange(state)) => {
                    self.lost = state.is_disconnected().then_some(self.now);
                }
                Output::Event(Event::Closed) => return Ok(Step::Ended),
                Output::Event(_) => {}
            }
        }
    }
}

#[cfg(test)]
#[path = "connection_tests.rs"]
mod tests;
