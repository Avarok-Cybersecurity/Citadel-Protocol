//! A client's SETTINGS frame that reaches the WebTransport listener in two pieces, with the
//! session's CONNECT stream arriving between them, must still be read whole.
//!
//! wtransport 0.7.2's driver read the peer's SETTINGS inside a `select!` that rebuilt the read
//! on every turn; when another branch (here the CONNECT stream) won while the frame was half
//! read, the frame's type and length were dropped and the payload was misread as frames. The
//! connection then closed with H3_EXCESSIVE_LOAD (263) or H3_FRAME_UNEXPECTED (261), or the
//! session never opened, depending on the order the settings came out of their HashMap
//! (upstream BiagioFesta/wtransport#331). A frame is written as three writes (type, length,
//! payload), so quinn can send a packet between them.
//!
//! The client here is plain QUIC, so the split and the interleaving are placed exactly.

use super::stream_conformance_tests::{accept_one, run, webtransport_listener};
use citadel_io::tokio::io::AsyncReadExt;
use citadel_io::tokio::time::{sleep, timeout};
use std::sync::Arc;
use std::time::Duration;
use wtransport::proto::frame::Frame;
use wtransport::proto::session::SessionRequest;
use wtransport::proto::settings::Settings;
use wtransport::proto::stream_header::StreamHeader;
use wtransport::VarInt;

/// Long enough for the listener's driver to read what has arrived and wait for more.
const SETTLE: Duration = Duration::from_millis(100);

/// The SETTINGS a WebTransport client sends (those wtransport's own client sends).
fn client_settings() -> Settings {
    Settings::builder()
        .qpack_max_table_capacity(VarInt::from_u32(0))
        .qpack_blocked_streams(VarInt::from_u32(0))
        .enable_connect_protocol()
        .enable_webtransport()
        .enable_h3_datagrams()
        .webtransport_max_sessions(VarInt::from_u32(1))
        .build()
}

fn encode(frame: &Frame<'_>) -> Vec<u8> {
    let mut bytes = Vec::new();
    frame.write(&mut bytes).expect("a Vec has room");
    bytes
}

async fn quic_client(server: std::net::SocketAddr) -> quinn::Connection {
    let mut tls = citadel_wire::quic::insecure::rustls_client_config();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let config = citadel_wire::quic::rustls_client_config_to_quinn_config(Arc::new(tls)).unwrap();
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(config);
    endpoint
        .connect(server, "localhost")
        .unwrap()
        .await
        .expect("the QUIC handshake")
}

/// The client's streams, all kept open: dropping a receive half stops the server's sending
/// half, and a stopped CONNECT stream ends the session.
struct Client {
    connection: quinn::Connection,
    _streams: (quinn::SendStream, BiStream, BiStream),
}

type BiStream = (quinn::SendStream, quinn::RecvStream);

/// Dials `url` the way a client whose SETTINGS frame went out in two packets does, the CONNECT
/// request between them, then opens the session's stream and sends `b"split"` on it.
async fn split_settings_client(
    server: std::net::SocketAddr,
    url: &str,
) -> Result<Client, quinn::WriteError> {
    let connection = quic_client(server).await;

    // The control stream: its type, then the SETTINGS frame's type and length only.
    let mut control_bytes = Vec::new();
    StreamHeader::new_control()
        .write(&mut control_bytes)
        .unwrap();
    let settings = client_settings();
    let settings_frame = settings.generate_frame();
    control_bytes.extend(encode(&settings_frame));
    let payload_at = control_bytes.len() - settings_frame.payload().len();
    let mut control = connection.open_uni().await.unwrap();
    control.write_all(&control_bytes[..payload_at]).await?;
    sleep(SETTLE).await;

    // The CONNECT request arrives while the listener waits for the SETTINGS payload.
    let request = SessionRequest::new(url).unwrap();
    let (mut connect, connect_recv) = connection.open_bi().await.unwrap();
    connect
        .write_all(&encode(&request.headers().generate_frame()))
        .await?;
    sleep(SETTLE).await;

    // The rest of the SETTINGS frame.
    control.write_all(&control_bytes[payload_at..]).await?;

    // The session's stream: WT_STREAM naming the CONNECT stream as the session, then bytes.
    let (mut data, data_recv) = connection.open_bi().await.unwrap();
    let connect_id = VarInt::try_from_u64(u64::from(connect.id())).unwrap();
    let session =
        wtransport::SessionId::try_from_session_stream(wtransport::StreamId::new(connect_id))
            .unwrap();
    let mut bytes = encode(&Frame::new_webtransport(session));
    bytes.extend_from_slice(b"split");
    data.write_all(&bytes).await?;
    Ok(Client {
        connection,
        _streams: (control, (connect, connect_recv), (data, data_recv)),
    })
}

#[test]
fn a_settings_frame_split_around_the_connect_stream_still_opens_the_session() {
    run(async {
        let mut wt = webtransport_listener();
        let server_addr = wt.listener.local_addr().unwrap();
        let url = wt.endpoint.to_string();

        // The listener is polled while the client dials: it is what accepts the QUIC handshake.
        let (client, server) = citadel_io::tokio::join!(
            split_settings_client(server_addr, &url),
            timeout(Duration::from_secs(5), accept_one(&mut wt.listener))
        );
        let client =
            client.unwrap_or_else(|err| panic!("the listener ended the connection: {err}"));
        let Ok(mut server) = server else {
            panic!(
                "the listener never accepted the session; the connection: {:?}",
                client.connection.close_reason()
            )
        };

        let mut received = [0u8; 5];
        timeout(Duration::from_secs(5), server.read_exact(&mut received))
            .await
            .expect("the session's bytes did not arrive")
            .unwrap();
        assert_eq!(&received, b"split");
        assert!(client.connection.close_reason().is_none());
    });
}
