//! Native client dial of a Citadel server's WebTransport route (`https://`).

use std::io;

use wtransport::stream::BiStream;
use wtransport::{ClientConfig, Endpoint};

use super::native_io::NativeClientConfig;
use super::native_webtransport::WebTransportByteStream;
use super::net::GenericNetworkStream;
use crate::constants::TCP_CONN_TIMEOUT;
use crate::proto::packet_processor::includes::Duration;
use crate::proto::peer::p2p_conn_handler::generic_error;
use citadel_io::WebTransportTimings;

/// Dial the server known as `endpoint`: its WebTransport route raced against its WebSocket when
/// `config`'s routes name one (`route_race`), the WebSocket alone otherwise.
pub(crate) async fn c2s_connect_web(
    config: &NativeClientConfig,
    endpoint: &citadel_io::WebSocketEndpoint,
    verification: citadel_io::CertVerification,
) -> io::Result<GenericNetworkStream> {
    let websocket =
        || super::native_ws_connect::c2s_connect_endpoint(None, endpoint, config, verification);
    let Some(routes) = &config.webtransport else {
        return websocket().await;
    };
    let Some(route) = routes.route_for(endpoint) else {
        return websocket().await;
    };
    let webtransport =
        c2s_connect_webtransport(None, &route, config, verification, routes.timings());
    let (stream, taken) =
        super::route_race::race(webtransport, websocket, routes.head_start()).await?;
    log::debug!(target: "citadel", "C2S to {endpoint} over {taken:?}");
    Ok(stream)
}

/// Connect to a Citadel server's WebTransport route and open the one stream the session runs on.
///
/// The server's certificate is verified exactly as for `wss://`: with the node's client config,
/// the native roots by default or the accept-any verifier under
/// `insecure_skip_cert_verification`, and a connection that requires verification refuses a
/// config that cannot verify.
pub async fn c2s_connect_webtransport(
    timeout: Option<Duration>,
    endpoint: &citadel_io::WebTransportEndpoint,
    client_config: &NativeClientConfig,
    verification: citadel_io::CertVerification,
    timings: WebTransportTimings,
) -> io::Result<GenericNetworkStream> {
    client_config.admits(verification)?;
    citadel_io::time::timeout(
        timeout.unwrap_or(TCP_CONN_TIMEOUT),
        dial(endpoint, client_config, timings),
    )
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("timed out connecting to {endpoint}"),
        )
    })?
}

async fn dial(
    endpoint: &citadel_io::WebTransportEndpoint,
    client_config: &NativeClientConfig,
    timings: WebTransportTimings,
) -> io::Result<GenericNetworkStream> {
    log::trace!(target: "citadel", "C2S WebTransport connect to {endpoint}");
    // HTTP/3 is the only protocol a WebTransport session runs on.
    let mut tls = (*client_config.config).clone();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let config = ClientConfig::builder()
        .with_bind_default()
        .with_custom_tls(tls)
        .keep_alive_interval(Some(timings.keep_alive))
        .max_idle_timeout(Some(timings.max_idle))
        .map_err(|err| generic_error(format!("WebTransport idle timeout: {err}")))?
        .build();
    let client = Endpoint::client(config)?;
    let local_addr = client.local_addr()?;
    let connection = client.connect(endpoint.as_str()).await.map_err(|err| {
        io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("WebTransport session to {endpoint} failed: {err}"),
        )
    })?;
    let opening = connection.open_bi().await.map_err(io::Error::other)?;
    let (send, recv) = opening.await.map_err(io::Error::other)?;
    let stream = WebTransportByteStream::new(
        BiStream::join((send, recv)),
        connection,
        Some(client),
        local_addr,
    );
    Ok(GenericNetworkStream::WebTransport(Box::new(stream)))
}
