//! # Basic Citadel Server Example
//!
//! This example demonstrates how to create a basic Citadel server that facilitates
//! peer-to-peer and group connections. This is the simplest form of a Citadel server,
//! which acts primarily as a connection broker.
//!
//! ## Features Demonstrated
//! - Basic server setup
//! - Connection brokering for P2P and group connections
//! - Server configuration using environment variables
//! - Use of the EmptyKernel for simple connection handling
//!
//! ## Usage
//! ```bash
//! export CITADEL_SERVER_ADDR="127.0.0.1:25000"
//! cargo run --example server_basic
//! ```
//!
//! ## Note
//! This server only facilitates connections between peers. It does not handle direct
//! client-server communication. For bidirectional client-server communication,
//! see the `server_echo.rs` example which uses a `ClientConnectListenerKernel`.

#[path = "../shared/max_level.rs"]
mod max_level;
#[path = "../shared/path_policy.rs"]
mod path_policy;
#[path = "../shared/server_limits.rs"]
mod server_limits;
#[path = "../shared/stun.rs"]
mod stun;

use citadel_sdk::prefabs::server;
use citadel_sdk::prelude::*;
use std::env;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let server_addr = env::var("CITADEL_SERVER_ADDR").expect("CITADEL_SERVER_ADDR not set");
    println!("Starting server on {server_addr}");

    // This is a basic server. It will only help facilitate p2p and group connections.
    // Clients will not be able to communicate directly with this server through channels.
    // If post-connection client-server bidirectional communication is needed, use a
    // `ClientConnectListenerKernel` instead which runs a closure each time a new connection is
    // established with a client
    let kernel = server::empty::EmptyKernel::default();

    // Build the server
    let node = DefaultNodeBuilder::default()
        .with_link_manager(LinkManagerMode::Legacy)
        .with_stun_servers(stun::from_env())
        .with_direct_path(citadel_sdk::prelude::PRODUCTION_DIRECT_PATH_POLICY)
        .with_max_security_level(max_level::extreme())
        .with_path_policy(path_policy::every_path_in_order())
        .with_server_limits(server_limits::one_machine())
        .with_node_type(NodeType::server(server_addr)?)
        .build(kernel)?;

    // Run the server
    node.await?;

    Ok(())
}
