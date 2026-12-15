//! An application that keeps one thing in several values -- the pages of a conversation and what
//! counts them -- changes them together: a crash leaves none of the changes or all of them, and
//! the account's record store is written once (one frame) however many there are. (A removal
//! among them kills a byte-map record, whose dead bytes the store then purges: that compaction
//! writes the other slot, not the one the frame went to.)
#[path = "common/hooked_slots.rs"]
mod hooked_slots;
#[path = "common/server_accounts.rs"]
mod server_accounts;

use async_trait::async_trait;
use citadel_io::tokio;
use citadel_kv::IoError;
use citadel_user::backend::file_io::{AsyncStreamWriter, DirEntry, FileIO};
use citadel_user::backend::file_io_backend::FileIOBackend;
use citadel_user::backend::kv::SlotFile;
use citadel_user::backend::std_file_io::StdFileIO;
use citadel_user::backend::BackendConnection;
use citadel_user::misc::AccountError;
use hooked_slots::{hooked_slot, SlotHooks};
use server_accounts::{cheap_argon, file_backend, fresh_dir, manager, register};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

type Backend = FileIOBackend<
    citadel_crypt::ratchets::stacked::StackedRatchet,
    citadel_crypt::ratchets::stacked::StackedRatchet,
>;

/// The disk, counting the writes to account stores, and refusing them while `full`.
#[derive(Default)]
struct Counts {
    /// Writes, by the slot file they went to.
    written: Mutex<HashMap<String, usize>>,
    full: AtomicBool,
}

impl Counts {
    fn by_slot(&self) -> HashMap<String, usize> {
        self.written.lock().unwrap().clone()
    }

    fn total(&self) -> usize {
        self.by_slot().values().sum()
    }
}

/// One slot's hooks, counting into the disk's.
struct SlotCounts {
    path: String,
    counts: Arc<Counts>,
}

impl SlotHooks for SlotCounts {
    fn on_write(&self, _len: usize) -> Result<bool, IoError> {
        if self.counts.full.load(Ordering::SeqCst) {
            return Err(IoError::new("the disk is full"));
        }
        let mut written = self.counts.written.lock().unwrap();
        *written.entry(self.path.clone()).or_default() += 1;
        Ok(false)
    }
    fn on_barrier(&self) -> Result<(), IoError> {
        Ok(())
    }
    fn settle_delay(&self) -> Option<std::time::Duration> {
        None
    }
}

#[derive(Default)]
struct CountedWrites {
    counts: Arc<Counts>,
}

#[async_trait]
impl FileIO for CountedWrites {
    async fn create_dir_all(&self, path: &str) -> Result<(), AccountError> {
        StdFileIO.create_dir_all(path).await
    }
    async fn write_file(&self, path: &str, data: &[u8]) -> Result<(), AccountError> {
        StdFileIO.write_file(path, data).await
    }
    async fn open_slot(&self, path: &str) -> Result<Box<dyn SlotFile>, AccountError> {
        let counts = SlotCounts {
            path: path.to_string(),
            counts: self.counts.clone(),
        };
        hooked_slot(path, Arc::new(counts))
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

    let before = disk.counts.by_slot();
    let holding = |path: &String| std::fs::metadata(path).is_ok_and(|m| m.len() > 0);
    let in_force: Vec<&String> = before.keys().filter(|path| holding(path)).collect();
    assert_eq!(in_force.len(), 1, "{before:?}");
    let in_force = in_force[0].clone();
    let changes = vec![
        ("page 2".to_string(), value("new")),
        ("count".to_string(), value("2")),
        ("page 1".to_string(), None),
    ];
    let changed = backend.change_byte_map_values(cid, 0, "chat", changes);
    changed.await.unwrap();
    let after = disk.counts.by_slot();
    let to = |path: &String| after.get(path).unwrap_or(&0) - before.get(path).unwrap_or(&0);
    assert_eq!(
        to(&in_force),
        1,
        "the changes were not one frame: {before:?} → {after:?}"
    );
    let store = in_force.trim_end_matches(char::is_numeric);
    for path in after
        .keys()
        .filter(|path| **path != in_force && to(path) > 0)
    {
        assert!(
            path.starts_with(store),
            "{path} written by a change to {in_force}"
        );
    }

    disk.counts.full.store(true, Ordering::SeqCst);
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

    // The retry: the same changes, which memory already holds. Memory is not the disk, so it
    // must not be skipped as unchanged; and once the disk is current, the same again costs
    // nothing (or this would be the optimisation removed).
    disk.counts.full.store(false, Ordering::SeqCst);
    let retried = vec![
        ("page 3".to_string(), value("x")),
        ("count".to_string(), value("3")),
    ];
    let retry = backend.change_byte_map_values(cid, 0, "chat", retried.clone());
    retry.await.unwrap();
    let before = disk.counts.total();
    let again = backend.change_byte_map_values(cid, 0, "chat", retried);
    again.await.unwrap();
    assert_eq!(disk.counts.total(), before, "a current disk was rewritten");
    let after_the_retry = all(&connected(&home, Arc::new(StdFileIO)).await, cid).await;
    let mut expected = expected;
    let _ = expected.insert("page 3".to_string(), b"x".to_vec());
    let _ = expected.insert("count".to_string(), b"3".to_vec());
    assert_eq!(
        after_the_retry, expected,
        "the retry was acknowledged but never stored"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
