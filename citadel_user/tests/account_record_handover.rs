//! An account moves whole between two agents' stores on one device: the record one store
//! gives is adopted by another, which gives the same record for as long as it does not change
//! it, and keeps the account across a restart.
#[path = "common/server_accounts.rs"]
mod server_accounts;

use citadel_io::tokio;
use citadel_user::backend::BackendType;
use server_accounts::{cheap_argon, file_backend, fresh_dir, manager, register};

#[tokio::test]
async fn a_record_handed_over_is_the_same_account_on_the_other_store_after_a_restart() {
    let (from_dir, to_dir) = (fresh_dir("handover_from"), fresh_dir("handover_to"));
    let from = manager(file_backend(&from_dir), cheap_argon()).await;
    let (cid, _) = register(&from, "handover_alice", "password123").await;
    let record = from
        .get_persistence_handler()
        .stored_account_record(cid)
        .await
        .unwrap()
        .expect("the registered account has a record");

    let to_backend = file_backend(&to_dir);
    let to = manager(to_backend.clone(), cheap_argon()).await;
    let adopted = to
        .get_persistence_handler()
        .adopt_account_record(record.clone())
        .await
        .unwrap();
    assert_eq!(adopted, cid);
    let stored = || async {
        to.get_persistence_handler()
            .stored_account_record(cid)
            .await
            .unwrap()
            .expect("the adopted account has a record")
    };
    let again = stored().await;
    // Not the bytes sent: decoding gives the ratchet a fresh nonce base (TransientNonceCounter),
    // so the store keeps the account as it decoded. The handover digests what the adopting store
    // gives, and needs that to be the same each time the store is unchanged.
    assert_eq!(
        again.len(),
        record.len(),
        "the same account, the same layout"
    );
    assert_eq!(
        stored().await,
        again,
        "a store that did not change gives the same record"
    );
    drop(to);

    let restarted = manager(to_backend, cheap_argon()).await;
    let username = restarted.get_username_by_cid(cid).await.unwrap();
    let _ = (
        std::fs::remove_dir_all(&from_dir),
        std::fs::remove_dir_all(&to_dir),
    );
    assert_eq!(username.as_deref(), Some("handover_alice"));
}

#[tokio::test]
async fn an_account_this_store_does_not_hold_has_no_record() {
    let mgr = manager(BackendType::InMemory, cheap_argon()).await;
    let none = mgr
        .get_persistence_handler()
        .stored_account_record(4242)
        .await
        .unwrap();
    assert_eq!(none, None);
}

#[tokio::test]
async fn a_record_that_is_not_an_account_is_refused() {
    let mgr = manager(BackendType::InMemory, cheap_argon()).await;
    let refused = mgr
        .get_persistence_handler()
        .adopt_account_record(b"not an account".to_vec())
        .await;
    assert!(refused.is_err());
}
