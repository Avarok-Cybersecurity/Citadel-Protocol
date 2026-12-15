//! Deleting an account in the browser removes its record store, over OPFS sync access handles and
//! over IndexedDB chunk images: no file named for it is left, and a byte search of everything the
//! store still holds does not find a value only that account held.
//!
//! Run by `ci/browser-store-test.sh`, in a dedicated Worker as the in-page agent runs.

#![cfg(all(target_family = "wasm", feature = "browser-storage"))]

#[path = "common/server_accounts.rs"]
mod server_accounts;

use citadel_user::backend::file_io::FileIO;
use citadel_user::backend::BackendType;
use server_accounts::{cheap_argon, manager, register_own};
use wasm_bindgen::prelude::*;
use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_dedicated_worker);

const CANARY: &[u8] = b"held only by the account that is deleted: 9d41f7e2";

fn fresh(kind: &str) -> String {
    format!("{kind}-{}", uuid::Uuid::new_v4())
}

fn holds(bytes: &[u8]) -> bool {
    bytes.windows(CANARY.len()).any(|at| at == CANARY)
}

/// Every file under `home`, as the store lists it: its path, and whether its bytes hold the canary.
async fn files(io: &dyn FileIO, home: &str) -> Vec<(String, bool)> {
    let (mut found, mut dirs) = (Vec::new(), vec![home.to_string()]);
    while let Some(dir) = dirs.pop() {
        for entry in io.read_dir(&dir).await.unwrap() {
            match entry.is_file {
                true => {
                    let bytes = io.read_file(&entry.path).await.unwrap();
                    found.push((entry.path, holds(&bytes)));
                }
                false => dirs.push(entry.path),
            }
        }
    }
    found
}

/// The files named for `cid`, and those holding the canary.
async fn what_is_kept(io: &dyn FileIO, home: &str, cid: u64) -> (Vec<String>, Vec<String>) {
    let (bare, dotted) = (format!("/{cid}"), format!("/{cid}."));
    let listed = files(io, home).await;
    let named = listed
        .iter()
        .filter(|(path, _)| path.ends_with(&bare) || path.contains(&dotted))
        .map(|(path, _)| path.clone());
    let holding = listed
        .iter()
        .filter(|(_, held)| *held)
        .map(|(p, _)| p.clone());
    (named.collect(), holding.collect())
}

type Kept = (Vec<String>, Vec<String>);

/// Deletes an account that holds the canary, and returns what was kept before and after, and what
/// `raw` (a search of the store's own records) found each time.
async fn deleted<F: std::future::Future<Output = usize>>(
    backend: BackendType,
    raw: impl Fn() -> F,
) -> ([Kept; 2], [usize; 2]) {
    let store = backend.file_store().unwrap();
    let mgr = manager(backend, cheap_argon()).await;
    let cid = register_own(&mgr, &fresh("deleted")).await;
    let _ = mgr
        .get_persistence_handler()
        .store_byte_map_value(cid, 9, "notes", "kept", CANARY.to_vec())
        .await
        .unwrap();
    let before = (
        what_is_kept(store.io.as_ref(), &store.home, cid).await,
        raw().await,
    );
    mgr.delete_client_by_cid(cid).await.unwrap();
    let after = (
        what_is_kept(store.io.as_ref(), &store.home, cid).await,
        raw().await,
    );
    ([before.0, after.0], [before.1, after.1])
}

fn assert_gone([before, after]: [Kept; 2]) {
    // The search finds the canary where it is, so finding none afterwards means something.
    // IndexedDB holds no record for a slot never written, so the second may not be listed.
    assert!(
        before.0.iter().any(|path| path.ends_with(".ckv0")),
        "{:?}",
        before.0
    );
    assert!(!before.1.is_empty(), "the canary was never stored");
    assert!(after.0.is_empty(), "files named for it: {:?}", after.0);
    assert!(after.1.is_empty(), "the canary is still in {:?}", after.1);
}

#[wasm_bindgen_test]
async fn a_deleted_accounts_opfs_store_is_gone() {
    let (kept, _) = deleted(BackendType::opfs(fresh("opfs")), || async { 0 }).await;
    assert_gone(kept);
}

#[wasm_bindgen(inline_js = r#"
export const raw_hits = (name, needle) => new Promise((resolve, reject) => {
  const opening = indexedDB.open(name);
  opening.onerror = () => reject(opening.error);
  opening.onsuccess = () => {
    const db = opening.result;
    const all = db.transaction('files').objectStore('files').getAll();
    all.onerror = () => reject(all.error);
    all.onsuccess = () => {
      db.close();
      const holds = (v) => v instanceof Uint8Array && v.length >= needle.length &&
        v.some((_, i) => needle.every((b, j) => v[i + j] === b));
      resolve(all.result.filter(holds).length);
    };
  };
});
"#)]
extern "C" {
    #[wasm_bindgen(catch)]
    async fn raw_hits(name: &str, needle: Vec<u8>) -> Result<JsValue, JsValue>;
}

/// IndexedDB keeps a slot's bytes as chunk records no listing shows, so every record in the
/// database is searched too, chunks included.
#[wasm_bindgen_test]
async fn a_deleted_accounts_indexeddb_store_is_gone() {
    let name = fresh("idb");
    let raw = || async {
        raw_hits(&name, CANARY.to_vec())
            .await
            .unwrap()
            .as_f64()
            .unwrap() as usize
    };
    let (kept, [before, after]) = deleted(BackendType::indexed_db(name.clone()), raw).await;
    assert_gone(kept);
    assert!(
        before > 0,
        "the raw search did not find the canary where it was"
    );
    assert_eq!(after, 0, "a record still holds the canary");
}
