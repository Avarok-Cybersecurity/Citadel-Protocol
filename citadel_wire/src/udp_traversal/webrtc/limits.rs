//! The unreliable channel's terms, and how much each channel may hold unsent.

use str0m::channel::{ChannelConfig, Reliability};

use super::super::webrtc_types::{RtcChannelKind, UDP_DATACHANNEL_ID, UDP_DATACHANNEL_LABEL};

/// Room for both channels' unacknowledged data.
pub(super) const MAX_BUFFERED: usize = 1024 * 1024;
/// The reliable channel's share, so a file or a burst of messages leaves room for a call.
const MAX_BUFFERED_RELIABLE: usize = 512 * 1024;
/// The most datagrams may hold; [`SendWindow`](super::send_window::SendWindow) says how much of it
/// the link can use.
pub(super) const MAX_BUFFERED_UNRELIABLE: usize = 256 * 1024;

pub(super) fn udp_channel() -> ChannelConfig {
    ChannelConfig {
        label: UDP_DATACHANNEL_LABEL.into(),
        ordered: false,
        reliability: Reliability::MaxRetransmits { retransmits: 0 },
        negotiated: Some(UDP_DATACHANNEL_ID),
        ..ChannelConfig::default()
    }
}

/// How much a channel of `kind` may hold before it takes no more.
pub(super) fn most_buffered(kind: RtcChannelKind) -> usize {
    match kind {
        RtcChannelKind::Reliable => MAX_BUFFERED_RELIABLE,
        RtcChannelKind::Unreliable => MAX_BUFFERED_UNRELIABLE,
    }
}
