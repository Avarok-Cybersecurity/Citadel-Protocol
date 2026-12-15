//! Every change to an account writes its records from the account as memory holds it when the
//! write starts. Two writes of one account that overlap must land in the order they were taken:
//! if the older one lands last, the newer change is gone from disk while memory still holds it,
//! and the next process to load the account never sees it.
//!
//! That is how a restarted client lost the resume token it had stored: the token's write landed
//! before a slower write of an older snapshot of the same account. A write is slow here where a
//! record store's is: in making the written bytes durable.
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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

type Backend = FileIOBackend<
    citadel_crypt::ratchets::stacked::StackedRatchet,
    citadel_crypt::ratchets::stacked::StackedRatchet,
>;

/// The disk, with the next write held back long enough for a later one to overtake it.
struct SlowNextWrite {
    disk: StdFileIO,
    hold: Arc<HoldNext>,
}

struct HoldNext(AtomicBool);

impl SlotHooks for HoldNext {
    fn on_write(&self, _len: usize) -> Result<bool, IoError> {
        Ok(false)
    }
    fn on_barrier(&self) -> Result<(), IoError> {
        Ok(())
    }
    fn settle_delay(&self) -> Option<Duration> {
        self.0
            .swap(false, Ordering::SeqCst)
            .then_some(Duration::from_millis(300))
    }
}

fn slow_next_write() -> Arc<SlowNextWrite> {
    let hold = Arc::new(HoldNext(AtomicBool::new(false)));
    Arc::new(SlowNextWrite {
        disk: StdFileIO,
        hold,
    })
}

#[async_trait]
impl FileIO for SlowNextWrite {
    async fn create_dir_all(&self, path: &str) -> Result<(), AccountError> {
        self.disk.create_dir_all(path).await
    }
    async fn write_file(&self, path: &str, data: &[u8]) -> Result<(), AccountError> {
        self.disk.write_file(path, data).await
    }
    async fn open_slot(&self, path: &str) -> Result<Box<dyn SlotFile>, AccountError> {
        hooked_slot(path, self.hold.clone())
    }
    async fn read_file(&self, path: &str) -> Result<Vec<u8>, AccountError> {
        self.disk.read_file(path).await
    }
    async fn remove_file(&self, path: &str) -> Result<(), AccountError> {
        self.disk.remove_file(path).await
    }
    async fn remove_dir_all(&self, path: &str) -> Result<(), AccountError> {
        self.disk.remove_dir_all(path).await
    }
    async fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>, AccountError> {
        self.disk.read_dir(path).await
    }
    async fn create_streaming_writer(
        &self,
        path: &str,
    ) -> Result<Box<dyn AsyncStreamWriter>, AccountError> {
        self.disk.create_streaming_writer(path).await
    }
}

async fn connected(home: &str, file_io: Arc<dyn FileIO>) -> Backend {
    let mut backend = Backend::new(home.to_string(), file_io);
    backend.connect().await.unwrap();
    backend
}

#[tokio::test]
async fn a_slow_write_of_an_older_snapshot_does_not_undo_a_newer_one() {
    let dir = fresh_dir("account_writes_in_order");
    let home = format!("{}/", dir.display());
    let cid = {
        let mgr = manager(file_backend(&dir), cheap_argon()).await;
        register(&mgr, "writes_in_order", "password123").await.0
    };

    let slow = slow_next_write();
    let backend = connected(&home, slow.clone()).await;
    slow.hold.0.store(true, Ordering::SeqCst);
    // The first write snapshots the account holding "first" and is held back; the second
    // snapshots it holding both and is not.
    let (first, second) = tokio::join!(
        backend.store_byte_map_value(cid, 0, "map", "first", b"1".to_vec()),
        async {
            tokio::task::yield_now().await;
            backend
                .store_byte_map_value(cid, 0, "map", "second", b"2".to_vec())
                .await
        }
    );
    first.unwrap();
    second.unwrap();

    let reloaded = connected(&home, Arc::new(StdFileIO)).await;
    for sub_key in ["first", "second"] {
        assert!(
            reloaded
                .get_byte_map_value(cid, 0, "map", sub_key)
                .await
                .unwrap()
                .is_some(),
            "{sub_key:?} was stored, but the account file on disk no longer holds it"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Another agent's record of the account replaces this one's while a write of it is under way.
/// Whichever goes first, the record is what is left: a save that read the account before it was
/// replaced must not put it back.
async fn a_record_adopted_during_a_write(name: &str, write_goes_first: bool) {
    let dir = fresh_dir(name);
    let home = format!("{}/", dir.display());
    let cid = {
        let mgr = manager(file_backend(&dir), cheap_argon()).await;
        register(&mgr, name, "password123").await.0
    };
    let record = {
        let other = connected(&home, Arc::new(StdFileIO)).await;
        let value = b"theirs".to_vec();
        other
            .store_byte_map_value(cid, 0, "map", "whose", value)
            .await
            .unwrap();
        let record = other.stored_account_record(cid).await.unwrap().unwrap();
        // This one has no word of it yet.
        other
            .remove_byte_map_value(cid, 0, "map", "whose")
            .await
            .unwrap();
        record
    };

    let slow = slow_next_write();
    let backend = connected(&home, slow.clone()).await;
    slow.hold.0.store(true, Ordering::SeqCst);
    let write = async {
        if !write_goes_first {
            tokio::task::yield_now().await;
        }
        backend
            .store_byte_map_value(cid, 0, "map", "mine", b"mine".to_vec())
            .await
    };
    let adopt = async {
        if write_goes_first {
            tokio::task::yield_now().await;
        }
        backend.adopt_account_record(record).await
    };
    let (written, adopted) = tokio::join!(write, adopt);
    written.unwrap();
    assert_eq!(adopted.unwrap(), cid);

    let reloaded = connected(&home, Arc::new(StdFileIO)).await;
    for (which, backend) in [("memory", &backend), ("disk", &reloaded)] {
        let whose = backend.get_byte_map_value(cid, 0, "map", "whose").await;
        assert_eq!(
            whose.unwrap().as_deref(),
            Some(b"theirs".as_slice()),
            "the adopted record is gone from {which}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_write_under_way_does_not_undo_an_adopted_record() {
    a_record_adopted_during_a_write("adopted_second", true).await;
}

#[tokio::test]
async fn a_write_that_waits_for_an_adoption_writes_the_adopted_record() {
    a_record_adopted_during_a_write("adopted_first", false).await;
}
