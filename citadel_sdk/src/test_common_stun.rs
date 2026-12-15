//! A loopback STUN responder for nodes under test and benches: a node identifies its NAT against
//! its STUN servers before it dials, and an unanswered server holds that for the identification
//! timeout (3 s), which a bench would then measure as connect time.

use citadel_io::tokio;
use std::net::SocketAddr;

/// Answers every STUN binding request with the sender's address (RFC 5389 §7.3).
pub async fn answer_stun(socket: tokio::net::UdpSocket) {
    let mut buf = [0u8; 1500];
    loop {
        let Ok((len, from)) = socket.recv_from(&mut buf).await else {
            return;
        };
        if let Some(response) = binding_success(&buf[..len], from) {
            let _ = socket.send_to(&response, from).await;
        }
    }
}

const MAGIC_COOKIE: u32 = 0x2112_A442;
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// The binding success response to `request`, carrying `from` as its XOR-MAPPED-ADDRESS, or
/// `None` when `request` is not a STUN binding request.
fn binding_success(request: &[u8], from: SocketAddr) -> Option<Vec<u8>> {
    let header = request.get(..20)?;
    let kind = u16::from_be_bytes([header[0], header[1]]);
    let cookie = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
    if kind != BINDING_REQUEST || cookie != MAGIC_COOKIE {
        return None;
    }
    let transaction_id = &header[8..20];
    let SocketAddr::V4(from) = from else {
        return None;
    };
    let port = from.port() ^ (MAGIC_COOKIE >> 16) as u16;
    let address = u32::from(*from.ip()) ^ MAGIC_COOKIE;
    let mut value = vec![0u8, 0x01];
    value.extend_from_slice(&port.to_be_bytes());
    value.extend_from_slice(&address.to_be_bytes());

    let mut response = Vec::with_capacity(32);
    response.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
    response.extend_from_slice(&(4 + value.len() as u16).to_be_bytes());
    response.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    response.extend_from_slice(transaction_id);
    response.extend_from_slice(&XOR_MAPPED_ADDRESS.to_be_bytes());
    response.extend_from_slice(&(value.len() as u16).to_be_bytes());
    response.extend_from_slice(&value);
    Some(response)
}
