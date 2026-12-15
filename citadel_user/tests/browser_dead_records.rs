//! In the browser stores (OPFS sync access handles, IndexedDB chunk images), a delete or overwrite
//! of a sensitive record has, once it returns, taken the old bytes out of everything the store
//! keeps: every file it lists, and every IndexedDB record. The classes and the cases are those of
//! `dead_records_leave_no_bytes` (native); control: drop the purge from `ACCOUNT_STORE_POLICY`.
//!
//! Run by `ci/browser-store-test.sh`, in a dedicated Worker as the in-page agent runs.

#![cfg(all(target_family = "wasm", feature = "browser-storage"))]

#[path = "common/browser_raw.rs"]
mod browser_raw;
#[path = "common/raw_search.rs"]
mod raw_search;
#[path = "common/server_accounts.rs"]
mod server_accounts;

use citadel_user::backend::file_io::FileIO;
use citadel_user::backend::BackendType;
use raw_search::old_only_windows;
use server_accounts::{cheap_argon, floor_argon, login, manager, register, Manager};
use std::sync::Arc;
use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_dedicated_worker);

const AGENT: u64 = 0;
const NO_PEER: u64 = 0;

fn fresh(kind: &str) -> String {
    format!("{kind}-{}", uuid::Uuid::new_v4())
}

fn canary(what: &str) -> Vec<u8> {
    format!("canary {what} {}", uuid::Uuid::new_v4()).into_bytes()
}

/// A browser store, searched raw.
struct Disk {
    backend: BackendType,
    io: Arc<dyn FileIO>,
    home: String,
    /// The IndexedDB database, whose records are searched too.
    idb: Option<String>,
}

impl Disk {
    fn opfs() -> Self {
        Self::new(BackendType::opfs(fresh("opfs")), None)
    }

    fn indexed_db() -> Self {
        let name = fresh("idb");
        Self::new(BackendType::indexed_db(name.clone()), Some(name))
    }

    fn new(backend: BackendType, idb: Option<String>) -> Self {
        let store = backend.file_store().unwrap();
        Self {
            backend,
            io: store.io,
            home: store.home,
            idb,
        }
    }

    /// Where any of `needles` is: the files that hold one, and the IndexedDB records that do.
    async fn holding(&self, needles: &[Vec<u8>]) -> Vec<String> {
        let mut found = browser_raw::holding(self.io.as_ref(), &self.home, needles).await;
        if let Some(name) = &self.idb {
            match browser_raw::raw_hits(name, needles).await {
                0 => {}
                records => found.push(format!("{records} IndexedDB records")),
            }
        }
        found
    }

    async fn contents(&self) -> Vec<Vec<u8>> {
        let files = browser_raw::files(self.io.as_ref(), &self.home).await;
        files.into_iter().map(|(_, bytes)| bytes).collect()
    }
}

async fn byte_map_kills(disk: &Disk, mgr: &Manager, cid: u64) {
    let db = mgr.get_persistence_handler();
    for kill in ["delete", "delete by key", "overwrite", "change to None"] {
        let (old, sub, key) = (
            canary(kill),
            format!("msgs_{kill}"),
            format!("values_{kill}"),
        );
        db.store_byte_map_value(cid, NO_PEER, &key, &sub, old.clone())
            .await
            .unwrap();
        db.store_byte_map_value(cid, NO_PEER, &key, "kept", b"kept".to_vec())
            .await
            .unwrap();
        assert!(
            !disk.holding(std::slice::from_ref(&old)).await.is_empty(),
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
        let left = disk.holding(&[old]).await;
        assert!(
            left.is_empty(),
            "cid {cid}, {kill}: the old value is in {left:?}"
        );
    }
}

async fn peers(disk: &Disk, mgr: &Manager) {
    let name = |tag: &str| {
        format!(
            "pc_{tag}_{}",
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        )
    };
    let (left, deleted, kept) = (name("left"), name("deleted"), name("kept"));
    let (left_cid, _) = register(mgr, &left, "password123").await;
    let (deleted_cid, _) = register(mgr, &deleted, "password123").await;
    let (b, _) = register(mgr, &kept, "password123").await;
    for peer in [left_cid, deleted_cid] {
        mgr.register_hyperlan_p2p_as_server(peer, b).await.unwrap();
    }
    let db = mgr.get_persistence_handler();
    db.deregister_p2p_as_server(left_cid, b).await.unwrap();
    mgr.delete_client_by_cid(deleted_cid).await.unwrap();
    let gone = disk.holding(&[deleted.into_bytes()]).await;
    assert!(gone.is_empty(), "a deleted account's name is in {gone:?}");
    // The deregistered peer still holds its own name, so B's files are what is searched; the
    // raw IndexedDB records cannot be told apart by account.
    let files = browser_raw::holding(disk.io.as_ref(), &disk.home, &[left.into_bytes()]).await;
    let of_b: Vec<&String> = files
        .iter()
        .filter(|path| path.contains(&format!("/{b}.")))
        .collect();
    assert!(of_b.is_empty(), "a deregistered peer's name is in {of_b:?}");
}

async fn ratchet(disk: &Disk, mgr: &Manager) {
    let (cid, _) = register(mgr, &fresh("ratchet")[..20], "password123").await;
    let cnac = mgr.get_client_by_cid(cid).await.unwrap().unwrap();
    let (old, before) = (
        bincode::serialize(cnac.get_session_crypto()).unwrap(),
        disk.contents().await,
    );
    cnac.on_session_init(server_accounts::toolset(cid));
    mgr.get_persistence_handler()
        .save_cnac(&cnac)
        .await
        .unwrap();
    let new = bincode::serialize(cnac.get_session_crypto()).unwrap();
    let kept = disk.holding(&old_only_windows(&before, &old, &new)).await;
    assert!(
        kept.is_empty(),
        "the old ratchet's key material is in {kept:?}"
    );
}

async fn password_hash(disk: Disk) {
    let weak = manager(disk.backend.clone(), cheap_argon()).await;
    let (cid, registration) = register(&weak, &fresh("password")[..20], "password123").await;
    drop(weak);
    let mgr = manager(disk.backend.clone(), floor_argon()).await;
    let auth = || async {
        let cnac = mgr.get_client_by_cid(cid).await.unwrap().unwrap();
        let bytes = bincode::serialize(&*cnac.auth_store()).unwrap();
        bytes
    };
    let (old, before) = (auth().await, disk.contents().await);
    let client = registration.decompose().3.unwrap();
    assert!(login(&mgr, cid, &client, "password123").await);
    let new = auth().await;
    let kept = disk.holding(&old_only_windows(&before, &old, &new)).await;
    assert!(kept.is_empty(), "the old password hash is in {kept:?}");
}

async fn agent_conversations(disk: Disk) {
    let mgr = manager(disk.backend.clone(), cheap_argon()).await;
    byte_map_kills(&disk, &mgr, AGENT).await;
}

async fn byte_map(disk: Disk) {
    let mgr = manager(disk.backend.clone(), cheap_argon()).await;
    let (cid, _) = register(&mgr, &fresh("byte-map")[..20], "password123").await;
    byte_map_kills(&disk, &mgr, cid).await;
}

async fn peer_records(disk: Disk) {
    let mgr = manager(disk.backend.clone(), cheap_argon()).await;
    peers(&disk, &mgr).await;
}

async fn ratchet_state(disk: Disk) {
    let mgr = manager(disk.backend.clone(), cheap_argon()).await;
    ratchet(&disk, &mgr).await;
}

/// One test per class and store, so a control shows each class failing on its own.
macro_rules! cases {
    ($($test:ident: $class:ident($disk:ident);)*) => {
        $(#[wasm_bindgen_test]
        async fn $test() {
            $class(Disk::$disk()).await;
        })*
    };
}

cases! {
    opfs_agent_conversations: agent_conversations(opfs);
    opfs_byte_map: byte_map(opfs);
    opfs_peer_records: peer_records(opfs);
    opfs_ratchet_state: ratchet_state(opfs);
    opfs_password_hash: password_hash(opfs);
    indexeddb_agent_conversations: agent_conversations(indexed_db);
    indexeddb_byte_map: byte_map(indexed_db);
    indexeddb_peer_records: peer_records(indexed_db);
    indexeddb_ratchet_state: ratchet_state(indexed_db);
    indexeddb_password_hash: password_hash(indexed_db);
}
