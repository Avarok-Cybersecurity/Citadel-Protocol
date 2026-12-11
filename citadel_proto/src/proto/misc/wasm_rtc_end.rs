//! A browser's end of a WebRTC path: the peer connection its [`RtcHost`] holds.
//!
//! The path code speaks only to the host, never to `RTCPeerConnection` itself, so it runs the same
//! whether the connection lives in this realm or on a page a Worker reaches.

use std::io;
use std::net::SocketAddr;

use citadel_wire::udp_traversal::hole_punched_socket::TargettedSocketAddr;
use citadel_wire::udp_traversal::webrtc_types::{RtcChannelKind, RtcRoute};

use super::udp_internal_interface::{UdpSplittableTypes, WebRtcDataChannelConnector};
use super::wasm_io::IceServerConfig;
use super::wasm_rtc_host::{RtcHost, RtcPeer, RtcPeerSpec, SessionDescription};
use super::wasm_stream::WasmDataChannelStream;
use crate::proto::peer::webrtc_path::end::{EndSpec, WebRtcEnd};

pub(super) struct HostedEnd(Box<dyn RtcPeer>);

impl HostedEnd {
    pub(super) fn open(
        host: &dyn RtcHost,
        spec: EndSpec,
        ice_servers: Vec<IceServerConfig>,
        relay_only: bool,
    ) -> io::Result<Self> {
        let spec = RtcPeerSpec {
            ice_servers,
            role: spec.role,
            unreliable: spec.unreliable,
        };
        let peer = match relay_only {
            true => host.create_relay_only_peer(spec),
            false => host.create_peer(spec),
        };
        peer.map(Self)
    }
}

impl WebRtcEnd for HostedEnd {
    type Stream = WasmDataChannelStream;

    async fn create_offer(&mut self) -> io::Result<SessionDescription> {
        self.0.create_offer().await
    }

    async fn accept_offer(&mut self, offer: SessionDescription) -> io::Result<SessionDescription> {
        self.0.accept_offer(offer).await
    }

    async fn apply_answer(&mut self, answer: SessionDescription) -> io::Result<()> {
        self.0.apply_answer(answer).await
    }

    async fn open_stream(&mut self) -> io::Result<Self::Stream> {
        let channel = self.0.open_channel(RtcChannelKind::Reliable).await?;
        Ok(WasmDataChannelStream::new(channel))
    }

    async fn open_datagrams(&mut self) -> io::Result<UdpSplittableTypes> {
        let channel = self.0.open_channel(RtcChannelKind::Unreliable).await?;
        // ICE owns the addresses and may change them.
        let none = SocketAddr::from(([0, 0, 0, 0], 0));
        let peer = TargettedSocketAddr::new_invariant(none);
        Ok(UdpSplittableTypes::WebRtc(WebRtcDataChannelConnector::new(
            channel, none, peer,
        )))
    }

    async fn route(&mut self) -> io::Result<RtcRoute> {
        self.0.route().await
    }
}
