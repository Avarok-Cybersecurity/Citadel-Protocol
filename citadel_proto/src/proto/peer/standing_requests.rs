//! That an account asked another to connect and is still waiting for the answer.
//!
//! The request itself is answered through its posting, which lives only as long as the asker's
//! session and at most `PEER_POSTING_TIMEOUT`. Someone who was away answers later than that, so
//! the server keeps the fact, and nothing more, until the request is answered: an acceptance then
//! connects the two whether or not the asker is there ([`super::super::packet_processor`]'s
//! `post_register`). It is kept once per pair, and goes when either side's answer, or the pair's
//! registration another way, settles it, so it never stands for a later request.

use crate::error::NetworkError;
use citadel_crypt::ratchets::Ratchet;
use citadel_user::backend::PersistenceHandler;

/// The byte map (`(asked, asker, STANDING_REQUESTS, ASKED)`).
const STANDING_REQUESTS: &str = "standing_requests";
const ASKED: &str = "asked";

pub(crate) async fn keep<R: Ratchet>(
    pers: &PersistenceHandler<R, R>,
    asked: u64,
    asker: u64,
) -> Result<(), NetworkError> {
    let _ = pers
        .store_byte_map_value(asked, asker, STANDING_REQUESTS, ASKED, vec![1])
        .await?;
    Ok(())
}

/// Whether `asker` is waiting for `asked`'s answer.
pub(crate) async fn stands<R: Ratchet>(
    pers: &PersistenceHandler<R, R>,
    asked: u64,
    asker: u64,
) -> Result<bool, NetworkError> {
    Ok(pers
        .get_byte_map_value(asked, asker, STANDING_REQUESTS, ASKED)
        .await?
        .is_some())
}

/// The pair's requests, either way, are answered.
pub(crate) async fn settle<R: Ratchet>(
    pers: &PersistenceHandler<R, R>,
    a: u64,
    b: u64,
) -> Result<(), NetworkError> {
    for (asked, asker) in [(a, b), (b, a)] {
        let _ = pers
            .remove_byte_map_value(asked, asker, STANDING_REQUESTS, ASKED)
            .await?;
    }
    Ok(())
}

#[cfg(all(test, not(target_family = "wasm")))]
mod tests {
    use super::*;
    use crate::proto::peer::mailbox::tests::backend;
    use citadel_io::tokio;

    #[tokio::test]
    async fn a_request_stands_one_way_until_either_side_settles_it() {
        let (manager, asked, asker, other) = backend().await;
        let pers = manager.get_persistence_handler();
        keep(pers, asked, asker).await.unwrap();
        assert!(stands(pers, asked, asker).await.unwrap());
        assert!(
            !stands(pers, asker, asked).await.unwrap(),
            "nobody asked back"
        );
        assert!(!stands(pers, asked, other).await.unwrap());

        settle(pers, asker, asked).await.unwrap();
        assert!(!stands(pers, asked, asker).await.unwrap());
    }
}
