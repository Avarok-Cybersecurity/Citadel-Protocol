//! # Byte Stream Client Example
//!
//! This example reads and writes a channel like a TCP stream: `PeerByteStream` implements tokio's
//! `AsyncRead` and `AsyncWrite` over a client-server channel (a P2P channel works the same way).
//! Each write is sent as one ordinary message of at most the chosen chunk length, so the
//! `server_echo` example, which echoes messages, echoes these bytes too.
//!
//! ## Prerequisites
//! - A running `server_echo` example
//!
//! ## Usage
//! ```bash
//! export CITADEL_SERVER_ADDR="127.0.0.1:25000"
//! cargo run --example client_byte_stream
//! ```

#[path = "../shared/max_level.rs"]
mod max_level;
#[path = "../shared/stun.rs"]
mod stun;

use citadel_sdk::{
    prefabs::client::single_connection::SingleClientServerConnectionKernel, prelude::*,
};
use std::env;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let server_addr = env::var("CITADEL_SERVER_ADDR").expect("CITADEL_SERVER_ADDR not set");

    let server_connection_settings = DefaultServerConnectionSettingsBuilder::transient(
        server_addr,
        CertVerification::SelfSignedAccepted,
    )
    .disable_udp()
    .build()?;

    let kernel = SingleClientServerConnectionKernel::new(
        server_connection_settings,
        |mut connection| async move {
            let channel = connection
                .take_channel()
                .ok_or_else(|| NetworkError::msg("the connection's channel was already taken"))?;
            let mut stream = PeerByteStream::new(channel, RECOMMENDED_STREAM_CHUNK_LEN)?;

            let sent = b"bytes in, bytes out: message boundaries are not visible to a reader";
            stream.write_all(sent).await?;
            stream.flush().await?;

            let mut echoed = vec![0u8; sent.len()];
            stream.read_exact(&mut echoed).await?;
            assert_eq!(&echoed[..], &sent[..]);
            println!("Echoed: {}", String::from_utf8_lossy(&echoed));

            connection.shutdown_kernel().await
        },
    );

    let client = DefaultNodeBuilder::default()
        .with_link_manager(LinkManagerMode::Legacy)
        .with_stun_servers(stun::from_env())
        .with_direct_path(citadel_sdk::prelude::PRODUCTION_DIRECT_PATH_POLICY)
        .with_max_security_level(max_level::extreme())
        .build(kernel)?;

    client.await?;
    Ok(())
}
