//! Where browsers reach a server. The server tells each client at connect, and the client keeps
//! it inside its account, so an account made over TCP can be continued from a browser, which
//! cannot dial TCP. Without the call the server names no such URL, and a browser refuses those
//! accounts (`ErrorCode::NoWebEndpoint`) instead of dialling an address it cannot reach.

use super::NodeBuilder;
use crate::prelude::{PlatformOps, Ratchet};
use citadel_io::WebSocketEndpoint;

impl<R: Ratchet, T: PlatformOps> NodeBuilder<R, T> {
    /// The `ws://`/`wss://` URL browsers reach this server at: its WebSocket listener, or the
    /// edge in front of it. A server setting.
    pub fn with_web_endpoint(&mut self, endpoint: WebSocketEndpoint) -> &mut Self {
        let mut server_only_settings = self.local_only_server_settings.clone().unwrap_or_default();
        server_only_settings.web_endpoint = Some(endpoint);
        self.local_only_server_settings = Some(server_only_settings);
        self
    }
}
