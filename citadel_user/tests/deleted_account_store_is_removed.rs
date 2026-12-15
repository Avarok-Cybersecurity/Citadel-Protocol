//! Deleting an account removes its record store from the disk: both slot files and every other
//! file named for it, so nothing it held can be read back from what is left. Removed, not
//! compacted: a store under the compaction threshold keeps a deleted record's bytes otherwise.
#[path = "common/server_accounts.rs"]
mod server_accounts;

use citadel_io::tokio;
use citadel_user::backend::file_io::PARTIAL_WRITE_EXTENSION;
use server_accounts::{cheap_argon, file_backend, fresh_dir, manager, register};
use std::path::{Path, PathBuf};

/// A value only the deleted account holds, searched for byte by byte in every file left.
const CANARY: &[u8] = b"held only by the account that is deleted: 5e0c2b9a";

fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut dirs = vec![dir.to_path_buf()];
    while let Some(at) = dirs.pop() {
        for entry in std::fs::read_dir(&at).into_iter().flatten().flatten() {
            match entry.file_type().unwrap().is_dir() {
                true => dirs.push(entry.path()),
                false => found.push(entry.path()),
            }
        }
    }
    found
}

fn holding_the_canary(dir: &Path) -> Vec<PathBuf> {
    let holds = |path: &PathBuf| {
        let bytes = std::fs::read(path).unwrap();
        bytes.windows(CANARY.len()).any(|at| at == CANARY)
    };
    files_under(dir).into_iter().filter(holds).collect()
}

/// The files in the accounts directories named for `cid`: `<cid>` or `<cid>.<anything>`.
fn named_for(dir: &Path, cid: u64) -> Vec<PathBuf> {
    let (bare, dotted) = (cid.to_string(), format!("{cid}."));
    let accounts = dir.join("accounts");
    let named = |path: &PathBuf| {
        let name = path.file_name().unwrap().to_string_lossy();
        name == bare || name.starts_with(&dotted)
    };
    files_under(&accounts).into_iter().filter(named).collect()
}

#[tokio::test]
async fn a_deleted_accounts_store_is_gone_from_the_disk() {
    let dir = fresh_dir("deleted_account_store");
    let mgr = manager(file_backend(&dir), cheap_argon()).await;
    let (a, _) = register(&mgr, "deleted_store_a", "password123").await;
    let (b, _) = register(&mgr, "deleted_store_b", "password123").await;
    let pers = mgr.get_persistence_handler();
    let _ = pers
        .store_byte_map_value(a, b, "notes", "kept", CANARY.to_vec())
        .await
        .unwrap();
    // What a whole-account write cut short by a crash leaves beside the store.
    let partial = format!("{a}.hca.1-0.{PARTIAL_WRITE_EXTENSION}");
    std::fs::write(dir.join("accounts/impersonal").join(partial), CANARY).unwrap();
    let before = (named_for(&dir, a), holding_the_canary(&dir));

    mgr.delete_client_by_cid(a).await.unwrap();
    let after = (named_for(&dir, a), holding_the_canary(&dir));
    let others_kept = named_for(&dir, b);
    // The account can be registered again, and is stored as it was the first time.
    let (again, _) = register(&mgr, "deleted_store_a", "password123").await;
    let stored_again = named_for(&dir, again);
    let _ = std::fs::remove_dir_all(&dir);
    // The search finds the canary where it is, so finding none afterwards means something.
    assert_eq!(before.0.len(), 3, "{:?}", before.0);
    assert!(!before.1.is_empty(), "the canary was never stored");
    assert!(
        after.0.is_empty(),
        "files named for the deleted account: {:?}",
        after.0
    );
    assert!(
        after.1.is_empty(),
        "the deleted account's value is still on disk in {:?}",
        after.1
    );
    assert!(!others_kept.is_empty(), "another account's store went too");
    assert_eq!(again, a);
    assert_eq!(stored_again.len(), 2, "{stored_again:?}");
}

#[tokio::test]
async fn a_purge_leaves_no_account_on_the_disk() {
    let dir = fresh_dir("purged_account_store");
    let mgr = manager(file_backend(&dir), cheap_argon()).await;
    let (a, _) = register(&mgr, "purged_store_a", "password123").await;
    let (b, _) = register(&mgr, "purged_store_b", "password123").await;
    let _ = mgr
        .get_persistence_handler()
        .store_byte_map_value(a, b, "notes", "kept", CANARY.to_vec())
        .await
        .unwrap();
    let before = holding_the_canary(&dir);

    assert!(mgr.purge().await.unwrap() >= 2);
    let after = holding_the_canary(&dir);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(!before.is_empty(), "the canary was never stored");
    assert!(after.is_empty(), "still on disk after a purge: {after:?}");
}
