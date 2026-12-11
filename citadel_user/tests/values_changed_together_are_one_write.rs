//! An application that keeps one thing in several values -- the pages of a conversation and what
//! counts them -- changes them together: a crash leaves none of the changes or all of them, and
//! the account's file, which every write replaces whole, is written once however many there are.
#[path = "common/server_accounts.rs"]
mod server_accounts;

use async_trait::async_trait;
use citadel_io::tokio;
use citadel_user::backend::file_io::{AsyncStreamWriter, DirEntry, FileIO};
use citadel_user::backend::file_io_backend::FileIOBackend;
use citadel_user::backend::std_file_io::StdFileIO;
use citadel_user::backend::BackendConnection;
use citadel_user::misc::AccountError;
use server_accounts::{cheap_argon, file_backend, fresh_dir, manager, register};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

type Backend = FileIOBackend<
    citadel_crypt::ratchets::stacked::StackedRatchet,
    citadel_crypt::ratchets::stacked::StackedRatchet,
>;

/// The disk, counting the files written, and refusing to write any while `full`.
#[derive(Default)]
struct CountedWrites {
    written: AtomicUsize,
    full: AtomicBool,
}

#[async_trait]
impl FileIO for CountedWrites {
    async fn create_dir_all(&self, path: &str) -> Result<(), AccountError> {
        StdFileIO.create_dir_all(path).await
    }
    async fn write_file(&self, path: &str, data: &[u8]) -> Result<(), AccountError> {
        if self.full.load(Ordering::SeqCst) {
            return Err(AccountError::msg("the disk is full"));
        }
        self.written.fetch_add(1, Ordering::SeqCst);
        StdFileIO.write_file(path, data).await
    }
    async fn read_file(&self, path: &str) -> Result<Vec<u8>, AccountError> {
        StdFileIO.read_file(path).await
    }
    async fn remove_file(&self, path: &str) -> Result<(), AccountError> {
        StdFileIO.remove_file(path).await
    }
    async fn remove_dir_all(&self, path: &str) -> Result<(), AccountError> {
        StdFileIO.remove_dir_all(path).await
    }
    async fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>, AccountError> {
        StdFileIO.read_dir(path).await
    }
    async fn create_streaming_writer(
        &self,
        path: &str,
    ) -> Result<Box<dyn AsyncStreamWriter>, AccountError> {
        StdFileIO.create_streaming_writer(path).await
    }
}

async fn connected(home: &str, io: Arc<dyn FileIO>) -> Backend {
    let mut backend = Backend::new(home.to_string(), io);
    backend.connect().await.unwrap();
    backend
}

fn value(text: &str) -> Option<Vec<u8>> {
    Some(text.as_bytes().to_vec())
}

async fn all(backend: &Backend, cid: u64) -> HashMap<String, Vec<u8>> {
    let values = backend.get_byte_map_values_by_key(cid, 0, "chat");
    values.await.unwrap()
}

#[tokio::test]
async fn several_values_change_in_one_write_and_none_does_when_it_fails() {
    let dir = fresh_dir("values_changed_together");
    let home = dir.to_string_lossy().into_owned();
    let cid = {
        let mgr = manager(file_backend(&dir), cheap_argon()).await;
        register(&mgr, "changes_together", "password123").await.0
    };
    let disk = Arc::new(CountedWrites::default());
    let backend = connected(&home, disk.clone()).await;
    let stored = backend.store_byte_map_value(cid, 0, "chat", "page 1", b"old".to_vec());
    assert!(stored.await.unwrap().is_none());

    let before = disk.written.load(Ordering::SeqCst);
    let changes = vec![
        ("page 2".to_string(), value("new")),
        ("count".to_string(), value("2")),
        ("page 1".to_string(), None),
    ];
    let changed = backend.change_byte_map_values(cid, 0, "chat", changes);
    changed.await.unwrap();
    assert_eq!(disk.written.load(Ordering::SeqCst) - before, 1);

    disk.full.store(true, Ordering::SeqCst);
    let changes = vec![
        ("page 3".to_string(), value("x")),
        ("count".to_string(), value("3")),
    ];
    let refused = backend.change_byte_map_values(cid, 0, "chat", changes);
    assert!(refused.await.is_err(), "a failed write was not reported");

    let after_a_restart = all(&connected(&home, Arc::new(StdFileIO)).await, cid).await;
    let expected = HashMap::from([
        ("page 2".to_string(), b"new".to_vec()),
        ("count".to_string(), b"2".to_vec()),
    ]);
    assert_eq!(after_a_restart, expected);
    let _ = std::fs::remove_dir_all(&dir);
}
