//! WebTransport on a node: a server's listener beside its WebSocket one, and a client's routes,
//! raced against the WebSocket (R6). Both are optional and neither has a default value: a node
//! built without them is WebSocket only, as before.

use super::NodeBuilder;
use crate::prelude::{PlatformOps, Ratchet};
use citadel_io::{WebTransportListen, WebTransportRoutes};

impl<R: Ratchet, T: PlatformOps> NodeBuilder<R, T> {
    /// A server setting: also accept WebTransport sessions, with `listen`'s address (UDP),
    /// certificate and timings. Each session's stream carries the same C2S bytes a WebSocket
    /// does. A platform that cannot serve WebTransport refuses to start the node.
    pub fn with_webtransport_listener(&mut self, listen: WebTransportListen) -> &mut Self {
        self.webtransport.listener = Some(listen);
        self
    }

    /// A client setting: for each server that `routes` names a WebTransport route for, dial it
    /// first and the server's WebSocket after its head start, keeping whichever connects first.
    pub fn with_webtransport_routes(&mut self, routes: WebTransportRoutes) -> &mut Self {
        self.webtransport.routes = Some(routes);
        self
    }
}
