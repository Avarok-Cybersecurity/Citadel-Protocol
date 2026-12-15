//! A delete or overwrite of a sensitive record has, once it returns, taken the old bytes out of
//! every file the node keeps: the agent's conversations (the CID-0 bucket), the SDK byte map, peer
//! records, and key material (ratchets, password hashes). A raw byte search of every file under
//! the node's directory finds no canary. Control: drop the purge from `ACCOUNT_STORE_POLICY`.
#[path = "common/raw_search.rs"]
mod raw_search;
#[path = "common/server_accounts.rs"]
mod server_accounts;

use citadel_io::tokio;
use raw_search::{contents, holding, old_only_windows};
use server_accounts::{
    cheap_argon, file_backend, floor_argon, fresh_dir, login, manager, register, Manager,
};
use std::path::Path;

/// The agent's own bucket, as the internal service names it.
const AGENT: u64 = 0;
const NO_PEER: u64 = 0;
const KEY: &str = "values";

fn canary(what: &str) -> Vec<u8> {
    format!("canary {what} {}", uuid::Uuid::new_v4()).into_bytes()
}

fn anywhere(dir: &Path, needles: &[Vec<u8>]) -> Vec<std::path::PathBuf> {
    holding(dir, |_| true, needles)
}

/// Each way a byte-map value dies, on `cid`'s store: a value stored as `canary`, a neighbour kept
/// so the store is not emptied, the kill, and the search.
async fn byte_map_kills_leave_no_bytes(mgr: &Manager, dir: &Path, cid: u64) {
    let db = mgr.get_persistence_handler();
    let kills = ["delete", "delete by key", "overwrite", "change to None"];
    for kill in kills {
        let (old, sub) = (canary(kill), format!("msgs_with_peer_{kill}"));
        let key = format!("{KEY}_{kill}");
        db.store_byte_map_value(cid, NO_PEER, &key, &sub, old.clone())
            .await
            .unwrap();
        db.store_byte_map_value(cid, NO_PEER, &key, "kept", b"kept".to_vec())
            .await
            .unwrap();
        assert!(
            !anywhere(dir, std::slice::from_ref(&old)).is_empty(),
            "{kill}: never stored"
        );
        match kill {
            "delete" => drop(
                db.remove_byte_map_value(cid, NO_PEER, &key, &sub)
                    .await
                    .unwrap(),
            ),
            "delete by key" => drop(
                db.remove_byte_map_values_by_key(cid, NO_PEER, &key)
                    .await
                    .unwrap(),
            ),
            "overwrite" => drop(
                db.store_byte_map_value(cid, NO_PEER, &key, &sub, b"edited".to_vec())
                    .await
                    .unwrap(),
            ),
            _ => db
                .change_byte_map_values(cid, NO_PEER, &key, vec![(sub.clone(), None)])
                .await
                .unwrap(),
        }
        let left = anywhere(dir, &[old]);
        assert!(
            left.is_empty(),
            "cid {cid}, {kill}: the old value is in {left:?}"
        );
    }
}

#[tokio::test]
async fn the_agents_conversations_leave_no_bytes() {
    let dir = fresh_dir("dead_records_agent");
    let mgr = manager(file_backend(&dir), cheap_argon()).await;
    byte_map_kills_leave_no_bytes(&mgr, &dir, AGENT).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn an_accounts_byte_map_leaves_no_bytes() {
    let dir = fresh_dir("dead_records_byte_map");
    let mgr = manager(file_backend(&dir), cheap_argon()).await;
    let (cid, _) = register(&mgr, "dead_records_byte_map", "password123").await;
    byte_map_kills_leave_no_bytes(&mgr, &dir, cid).await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// A peer's username in the other account's store: gone after a deregistration from that store's
/// files, and after the peer's deletion from every file.
#[tokio::test]
async fn records_about_a_peer_leave_no_bytes() {
    let dir = fresh_dir("dead_records_peers");
    let mgr = manager(file_backend(&dir), cheap_argon()).await;
    let name = |tag: &str| {
        format!(
            "pc_{tag}_{}",
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        )
    };
    let (left, deleted, b) = (name("left"), name("deleted"), name("kept"));
    let ((left_cid, _), (deleted_cid, _), (b, _)) = (
        register(&mgr, &left, "password123").await,
        register(&mgr, &deleted, "password123").await,
        register(&mgr, &b, "password123").await,
    );
    let of_b = |file: &str| file.starts_with(&format!("{b}."));
    let names = [left.into_bytes(), deleted.into_bytes()];
    for peer in [left_cid, deleted_cid] {
        mgr.register_hyperlan_p2p_as_server(peer, b).await.unwrap();
    }
    assert_eq!(
        holding(&dir, of_b, &names).len(),
        1,
        "B's store never named its peers"
    );

    let db = mgr.get_persistence_handler();
    db.deregister_p2p_as_server(left_cid, b).await.unwrap();
    let kept = holding(&dir, of_b, &names[..1]);
    assert!(kept.is_empty(), "a deregistered peer's name is in {kept:?}");

    mgr.delete_client_by_cid(deleted_cid).await.unwrap();
    let kept = anywhere(&dir, &names[1..]);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(kept.is_empty(), "a deleted account's name is in {kept:?}");
}

/// The ratchet state a session's start replaced: none of the old key material is on disk.
#[tokio::test]
async fn a_replaced_ratchet_leaves_no_bytes() {
    let dir = fresh_dir("dead_records_ratchet");
    let mgr = manager(file_backend(&dir), cheap_argon()).await;
    let (cid, _) = register(&mgr, "dead_records_ratchet", "password123").await;
    let cnac = mgr.get_client_by_cid(cid).await.unwrap().unwrap();
    let old = bincode::serialize(cnac.get_session_crypto()).unwrap();
    let before = contents(&dir);
    cnac.on_session_init(server_accounts::toolset(cid));
    mgr.get_persistence_handler()
        .save_cnac(&cnac)
        .await
        .unwrap();
    let new = bincode::serialize(cnac.get_session_crypto()).unwrap();
    let old_key = old_only_windows(&before, &old, &new);
    let kept = anywhere(&dir, &old_key);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        kept.is_empty(),
        "the old ratchet's key material is in {kept:?}"
    );
}

/// The password hash a login re-hashed (a hash below the floor, on a node that meets it): none of
/// the old hash is on disk.
#[tokio::test]
async fn a_replaced_password_hash_leaves_no_bytes() {
    let dir = fresh_dir("dead_records_password");
    let weak = manager(file_backend(&dir), cheap_argon()).await;
    let (cid, registration) = register(&weak, "dead_records_password", "password123").await;
    let client = registration.decompose().3.unwrap();
    drop(weak);
    let mgr = manager(file_backend(&dir), floor_argon()).await;
    let auth = |mgr: &Manager| {
        let mgr = mgr.clone();
        async move {
            let cnac = mgr.get_client_by_cid(cid).await.unwrap().unwrap();
            let bytes = bincode::serialize(&*cnac.auth_store()).unwrap();
            bytes
        }
    };
    let (old, before) = (auth(&mgr).await, contents(&dir));
    assert!(login(&mgr, cid, &client, "password123").await);
    let new = auth(&mgr).await;
    assert_ne!(old, new, "the login did not re-hash");
    let old_hash = old_only_windows(&before, &old, &new);
    let kept = anywhere(&dir, &old_hash);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(kept.is_empty(), "the old password hash is in {kept:?}");
}
