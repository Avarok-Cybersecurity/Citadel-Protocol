//! A server given a listener its caller already bound serves on that socket, over TCP or TLS,
//! instead of binding the address it was configured with.

use super::native_bind::create_listener;
use super::native_config::{NativeOrderedReliableConfig, NativeSecureConfig};
use citadel_io::{tokio, ServerMode};
use std::net::{SocketAddr, TcpListener};

/// What the node would bind if it ignored the caller's listener: a port of its own choosing.
fn unrelated_bind() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

fn bound() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind(unrelated_bind()).unwrap();
    let addr = listener.local_addr().unwrap();
    (listener, addr)
}

fn tls_on(listener: TcpListener) -> NativeSecureConfig {
    NativeSecureConfig::self_signed()
        .unwrap()
        .with_std_listener(listener)
        .unwrap()
}

#[tokio::test]
async fn a_tls_server_serves_on_the_listener_it_was_given() {
    let (listener, addr) = bound();
    let mode = ServerMode::OrderedReliableSecure(tls_on(listener));
    let (_served, served_on) = create_listener(mode, None, None, unrelated_bind()).unwrap();
    assert_eq!(served_on, addr);
    tokio::net::TcpStream::connect(addr)
        .await
        .expect("the given socket accepts connections");
}

#[tokio::test]
async fn a_tls_server_given_a_tokio_listener_serves_on_it() {
    let listener = tokio::net::TcpListener::bind(unrelated_bind())
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let config = NativeSecureConfig::self_signed()
        .unwrap()
        .with_tokio_listener(listener);
    let mode = ServerMode::OrderedReliableSecure(config);
    let (_served, served_on) = create_listener(mode, None, None, unrelated_bind()).unwrap();
    assert_eq!(served_on, addr);
}

#[tokio::test]
async fn a_tcp_server_serves_on_the_listener_it_was_given() {
    let (listener, addr) = bound();
    let config = NativeOrderedReliableConfig::from_std_listener(listener).unwrap();
    let mode = ServerMode::OrderedReliable(config);
    let (_served, served_on) = create_listener(mode, None, None, unrelated_bind()).unwrap();
    assert_eq!(served_on, addr);
}

#[tokio::test]
async fn a_given_listener_is_served_once() {
    let (listener, _) = bound();
    let config = tls_on(listener);
    let again = ServerMode::OrderedReliableSecure(config.clone());
    let _first = create_listener(
        ServerMode::OrderedReliableSecure(config),
        None,
        None,
        unrelated_bind(),
    )
    .unwrap();
    let err = create_listener(again, None, None, unrelated_bind())
        .err()
        .expect("a second bind took a listener already served");
    assert!(err.to_string().contains("already taken"), "{err}");
}

#[tokio::test]
async fn a_tls_server_without_a_listener_binds_its_address() {
    let mode = ServerMode::OrderedReliableSecure(NativeSecureConfig::self_signed().unwrap());
    let (_served, served_on) = create_listener(mode, None, None, unrelated_bind()).unwrap();
    assert_ne!(served_on.port(), 0);
}
