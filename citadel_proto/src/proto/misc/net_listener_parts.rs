//! Building a `GenericNetworkListener` from its parts, for transports defined in their own
//! modules (WebTransport). A child of `net`, so it reaches the listener's private fields.

use super::{GenericNetworkListener, GenericNetworkStream, StreamOutputImpl};
use std::net::SocketAddr;
use std::pin::Pin;

impl GenericNetworkListener {
    /// A listener from an accept loop (`future`) feeding `recv`: how transports defined in their
    /// own modules (WebTransport) build one.
    pub(in crate::proto::misc) fn from_parts(
        future: Pin<Box<dyn StreamOutputImpl>>,
        recv: citadel_io::tokio::sync::mpsc::Receiver<
            std::io::Result<(GenericNetworkStream, SocketAddr)>,
        >,
        local_addr: SocketAddr,
    ) -> Self {
        Self {
            future: Some(future),
            recv,
            local_addr,
            quic_endpoint: None,
            redirect_to_quic: None,
            tls_domain: None,
        }
    }
}
