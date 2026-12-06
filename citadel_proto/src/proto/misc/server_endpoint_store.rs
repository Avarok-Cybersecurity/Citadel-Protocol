//! Where a client account remembers the WebSocket URL of its server.
//!
//! An account's CNAC records its server as a `SocketAddr`, which cannot name a server behind an
//! HTTP edge (many share the edge's addresses). The URL it registered to is kept beside it, in the
//! account's own byte map, so a later credentialed connect dials the same URL instead of the bare
//! address. The CNAC's serialized form is untouched, so accounts stored before this existed load
//! as before and connect as before.
//!
//! Beside it, under its own sub-key, is the URL the server says browsers reach it at
//! (`web_endpoint` in a connect's success). A native node dials what the account registered to;
//! a browser, which cannot dial TCP, dials that or else the server's word, and refuses
//! (`NoWebEndpoint`) an account with neither. Both travel inside the account's record, so an
//! account handed between agents on a device keeps them.

use citadel_crypt::ratchets::Ratchet;
use citadel_io::WebSocketEndpoint;
use citadel_user::account_manager::AccountManager;

use crate::error::NetworkError;

/// Reserved for the protocol; distinct from the SDK key-value store's own key, so clearing an
/// application's key-value data never forgets the server.
const KEY: &str = "_INTERNAL_SERVER_ENDPOINT";
const SUB_KEY: &str = "url";
/// What the server says browsers reach it at; never dialled by a native node.
const WEB_SUB_KEY: &str = "web";
/// The account's own entries, as opposed to any peer's.
const SELF_PEER_CID: u64 = 0;

pub(crate) async fn store<R: Ratchet>(
    account_manager: &AccountManager<R, R>,
    cid: u64,
    endpoint: &WebSocketEndpoint,
) -> Result<(), NetworkError> {
    put(account_manager, cid, SUB_KEY, endpoint).await
}

/// Keeps what the server said browsers reach it at, at each sign-in that says it.
pub(crate) async fn store_advertised<R: Ratchet>(
    account_manager: &AccountManager<R, R>,
    cid: u64,
    endpoint: &WebSocketEndpoint,
) -> Result<(), NetworkError> {
    put(account_manager, cid, WEB_SUB_KEY, endpoint).await
}

async fn put<R: Ratchet>(
    account_manager: &AccountManager<R, R>,
    cid: u64,
    sub_key: &str,
    endpoint: &WebSocketEndpoint,
) -> Result<(), NetworkError> {
    account_manager
        .get_persistence_handler()
        .store_byte_map_value(
            cid,
            SELF_PEER_CID,
            KEY,
            sub_key,
            endpoint.as_str().as_bytes().to_vec(),
        )
        .await
        .map(|_previous| ())
        .map_err(|err| NetworkError::generic(err.into_string()))
}

/// The WebSocket URL the account `cid` registered to, or `None` for an account whose server is
/// its address.
pub async fn load<R: Ratchet>(
    account_manager: &AccountManager<R, R>,
    cid: u64,
) -> Result<Option<WebSocketEndpoint>, NetworkError> {
    get(account_manager, cid, SUB_KEY).await
}

/// What the server last said browsers reach it at, if it said.
pub async fn load_advertised<R: Ratchet>(
    account_manager: &AccountManager<R, R>,
    cid: u64,
) -> Result<Option<WebSocketEndpoint>, NetworkError> {
    get(account_manager, cid, WEB_SUB_KEY).await
}

/// The URL a credentialed connect dials for account `cid`, whose server address is `addr`:
/// natively the one it registered to, or none (its address, over TCP); in a browser that, or
/// else the server's advertised URL, and never the bare address of an account made over TCP.
pub(crate) async fn for_dial<R: Ratchet>(
    account_manager: &AccountManager<R, R>,
    cid: u64,
    addr: std::net::SocketAddr,
) -> Result<Option<WebSocketEndpoint>, NetworkError> {
    let registered = load(account_manager, cid).await?;
    let advertised = if cfg!(target_family = "wasm") && registered.is_none() {
        load_advertised(account_manager, cid).await?
    } else {
        None
    };
    choose(
        cfg!(target_family = "wasm"),
        cid,
        addr,
        registered,
        advertised,
    )
}

/// `for_dial`'s rule, apart from the store.
pub(crate) fn choose(
    in_browser: bool,
    cid: u64,
    addr: std::net::SocketAddr,
    registered: Option<WebSocketEndpoint>,
    advertised: Option<WebSocketEndpoint>,
) -> Result<Option<WebSocketEndpoint>, NetworkError> {
    match (registered, in_browser) {
        (Some(registered), _) => Ok(Some(registered)),
        (None, false) => Ok(None),
        (None, true) => advertised
            .map(Some)
            .ok_or_else(|| citadel_io::error!(citadel_io::ErrorCode::NoWebEndpoint, cid, addr)),
    }
}

async fn get<R: Ratchet>(
    account_manager: &AccountManager<R, R>,
    cid: u64,
    sub_key: &str,
) -> Result<Option<WebSocketEndpoint>, NetworkError> {
    let stored = account_manager
        .get_persistence_handler()
        .get_byte_map_value(cid, SELF_PEER_CID, KEY, sub_key)
        .await
        .map_err(|err| NetworkError::generic(err.into_string()))?;
    match stored {
        None => Ok(None),
        Some(bytes) => {
            let url = String::from_utf8(bytes).map_err(|err| {
                NetworkError::generic(format!(
                    "stored server endpoint for {cid} is not UTF-8: {err}"
                ))
            })?;
            WebSocketEndpoint::parse(&url).map(Some)
        }
    }
}

/// Keeps the server's word on where browsers reach it, so the account can be continued in a
/// browser. The sign-in stands either way: a URL that does not parse, or a store that fails, is
/// logged and the account keeps what it had.
pub(crate) async fn remember_advertised<R: Ratchet>(
    account_manager: &AccountManager<R, R>,
    cid: u64,
    url: &str,
) {
    let kept = match WebSocketEndpoint::parse(url) {
        Ok(endpoint) => store_advertised(account_manager, cid, &endpoint).await,
        Err(err) => Err(err),
    };
    if let Err(err) = kept {
        log::warn!(target: "citadel", "{cid}: the server's browser URL was not kept: {err}");
    }
}

#[cfg(test)]
#[path = "server_endpoint_store_tests.rs"]
mod tests;
