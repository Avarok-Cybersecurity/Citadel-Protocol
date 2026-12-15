//! A removed store stays removed: what waited on it while it went, and what comes after, find it
//! gone rather than making its files anew.

use super::{slot_paths, KvAccounts};
use crate::backend::std_file_io::StdFileIO;
use citadel_io::tokio;
use citadel_kv::Batch;
use std::sync::Arc;

fn a_put() -> Batch {
    let mut batch = Batch::new();
    let _ = batch.put(b"k".to_vec(), b"held".to_vec());
    batch
}

fn fresh_stem() -> (std::path::PathBuf, String) {
    let dir = std::env::temp_dir().join(format!("kv_removal_{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let stem = format!("{}/7", dir.display());
    (dir, stem)
}

fn any_slot_left(stem: &str) -> bool {
    slot_paths(stem)
        .iter()
        .any(|path| std::path::Path::new(path).exists())
}

/// Lets every spawned task run until it waits.
async fn settle() {
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_write_that_waited_on_a_deleted_store_does_not_bring_it_back() {
    let (dir, stem) = fresh_stem();
    let kv = Arc::new(KvAccounts::new(Arc::new(StdFileIO)));
    kv.write(7, &stem, None, Some(a_put())).await.unwrap();
    assert!(any_slot_left(&stem), "the store was never written");

    // A write under way holds the store; the delete waits for it, and a write queues after both.
    let cell = kv.cell(7);
    let under_way = cell.lock().await;
    let deleting = tokio::spawn({
        let (kv, stem) = (kv.clone(), stem.clone());
        async move { kv.delete(7, &stem).await }
    });
    settle().await;
    let writing = tokio::spawn({
        let (kv, stem) = (kv.clone(), stem.clone());
        async move { kv.write(7, &stem, None, Some(a_put())).await }
    });
    settle().await;
    assert!(!deleting.is_finished(), "the delete did not wait");
    drop(under_way);

    deleting.await.unwrap().unwrap();
    let waited = writing.await.unwrap();
    let later = kv.write(7, &stem, None, Some(a_put())).await;
    let left = any_slot_left(&stem);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(waited.is_err(), "a write that waited reopened the store");
    assert!(later.is_err(), "a write after the delete reopened the store");
    assert!(!left, "the deleted store's files are back");
}
