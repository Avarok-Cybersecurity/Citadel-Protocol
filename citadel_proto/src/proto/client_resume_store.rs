//! Client side: each account's latest resume token, kept in the account backend so it outlives
//! the client process.
//!
//! [`ResumeTokens`](crate::proto::session_resume::ResumeTokens) holds the token in memory, so a
//! client that restarted (an agent updated or relaunched while its server still held its
//! session) had nothing to present: its next login was refused until the server's keep-alive let
//! the dead session go, and was asked the admission check again. The token is therefore written
//! through the backend's byte map when a connect issues it, and read back by the next connect
//! when memory has none. Like the token itself, it grants nothing alone: a server consults it only
//! after a login has fully authenticated.
//!
//! Layout: `(cid, 0, "client_session_resume", "token")` → the token's bytes. A connect that is
//! issued no token removes it, as memory does.

use crate::proto::session_resume::ResumeToken;
use citadel_crypt::ratchets::Ratchet;
use citadel_user::backend::PersistenceHandler;
use citadel_user::misc::AccountError;

const MAP: &str = "client_session_resume";
const KEY: &str = "token";
const NO_PEER: u64 = 0;

/// Records what `cid`'s latest connect was issued.
pub(crate) async fn save<R: Ratchet>(
    pers: &PersistenceHandler<R, R>,
    cid: u64,
    issued: Option<ResumeToken>,
) -> Result<(), AccountError> {
    match issued {
        Some(token) => pers
            .store_byte_map_value(cid, NO_PEER, MAP, KEY, token.to_bytes().to_vec())
            .await
            .map(|_| ()),
        None => pers
            .remove_byte_map_values_by_key(cid, NO_PEER, MAP)
            .await
            .map(|_| ()),
    }
}

/// The token `cid`'s latest connect was issued, as stored.
pub(crate) async fn load<R: Ratchet>(
    pers: &PersistenceHandler<R, R>,
    cid: u64,
) -> Result<Option<ResumeToken>, AccountError> {
    let Some(bytes) = pers.get_byte_map_value(cid, NO_PEER, MAP, KEY).await? else {
        return Ok(None);
    };
    let bytes: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
        AccountError::msg(format!(
            "a stored resume token is {} bytes, not 32",
            bytes.len()
        ))
    })?;
    Ok(Some(ResumeToken::from_bytes(bytes)))
}
