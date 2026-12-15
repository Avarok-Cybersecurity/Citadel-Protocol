//! A compaction empties the slot it leaves, and the store's own barrier covers only the slot it
//! wrote. A delete that purged has, once it returns, made that truncation durable as well: a power
//! cut straight after it cannot bring the old slot's bytes back. The disk here keeps, per slot
//! file, only what the last barrier made durable. Control: skip `settle_truncation` in
//! `AccountStore::settle`.
//!
//! That barrier runs on the blocking pool, never on the caller's thread: another task on the same
//! single-threaded runtime makes progress while it runs. Control: call `flush` inline.
#[path = "common/server_accounts.rs"]
mod server_accounts;

use async_trait::async_trait;
use citadel_io::tokio;
use citadel_kv::{BlockIo, FileSlot, IoError};
use citadel_user::backend::file_io::{AsyncStreamWriter, DirEntry, FileIO};
use citadel_user::backend::file_io_backend::FileIOBackend;
use citadel_user::backend::kv::SlotFile;
use citadel_user::backend::std_file_io::StdFileIO;
use citadel_user::backend::BackendConnection;
use citadel_user::misc::AccountError;
use server_accounts::{cheap_argon, file_backend, fresh_dir, manager, register};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

type Backend = FileIOBackend<
    citadel_crypt::ratchets::stacked::StackedRatchet,
    citadel_crypt::ratchets::stacked::StackedRatchet,
>;

/// What survives a power cut: each slot file as its last barrier left it.
type Durable = Arc<Mutex<HashMap<String, Vec<u8>>>>;

struct PowerSlot {
    inner: FileSlot,
    path: String,
    durable: Durable,
}

impl PowerSlot {
    fn made_durable(&self) -> Result<(), IoError> {
        let mut image = vec![0; self.inner.len()? as usize];
        self.inner.read_at(0, &mut image)?;
        let _ = self
            .durable
            .lock()
            .unwrap()
            .insert(self.path.clone(), image);
        Ok(())
    }
}

impl BlockIo for PowerSlot {
    fn len(&self) -> Result<u64, IoError> {
        self.inner.len()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), IoError> {
        self.inner.read_at(offset, buf)
    }
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), IoError> {
        self.inner.write_at(offset, data)
    }
    fn set_len(&mut self, len: u64) -> Result<(), IoError> {
        self.inner.set_len(len)
    }
    fn flush(&mut self) -> Result<(), IoError> {
        self.inner.flush()?;
        self.made_durable()
    }
}

#[async_trait]
impl SlotFile for PowerSlot {
    async fn settle(&mut self) -> Result<(), AccountError> {
        self.inner.settle().await
    }
    async fn settle_truncation(&mut self) -> Result<(), AccountError> {
        self.inner.settle_truncation().await?;
        self.made_durable()
            .map_err(|err| AccountError::msg(err.message))
    }
}

#[derive(Default)]
struct PowerDisk {
    durable: Durable,
}

#[async_trait]
impl FileIO for PowerDisk {
    async fn create_dir_all(&self, path: &str) -> Result<(), AccountError> {
        StdFileIO.create_dir_all(path).await
    }
    async fn write_file(&self, path: &str, data: &[u8]) -> Result<(), AccountError> {
        StdFileIO.write_file(path, data).await
    }
    async fn open_slot(&self, path: &str) -> Result<Box<dyn SlotFile>, AccountError> {
        let inner = FileSlot::open(path).map_err(|err| AccountError::msg(err.to_string()))?;
        let slot = PowerSlot {
            inner,
            path: path.to_string(),
            durable: self.durable.clone(),
        };
        slot.made_durable()
            .map_err(|err| AccountError::msg(err.message))?;
        Ok(Box::new(slot))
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

fn holding(durable: &Durable, needle: &[u8]) -> Vec<String> {
    let durable = durable.lock().unwrap();
    let holds = |bytes: &Vec<u8>| bytes.windows(needle.len()).any(|at| at == needle);
    let mut paths: Vec<String> = durable
        .iter()
        .filter(|(_, bytes)| holds(bytes))
        .map(|(path, _)| path.clone())
        .collect();
    paths.sort();
    paths
}

#[tokio::test]
async fn a_purging_delete_leaves_no_bytes_a_power_cut_could_restore() {
    let dir = fresh_dir("emptied_slot_is_durable");
    let home = dir.to_string_lossy().into_owned();
    let cid = {
        let mgr = manager(file_backend(&dir), cheap_argon()).await;
        register(&mgr, "emptied_slot_durable", "password123")
            .await
            .0
    };
    let disk = Arc::new(PowerDisk::default());
    let mut backend = Backend::new(home, disk.clone());
    backend.connect().await.unwrap();
    let canary = format!("canary {}", uuid::Uuid::new_v4()).into_bytes();
    let stored = backend.store_byte_map_value(cid, 0, "chat", "message", canary.clone());
    assert!(stored.await.unwrap().is_none());
    let kept = backend.store_byte_map_value(cid, 0, "chat", "kept", b"kept".to_vec());
    assert!(kept.await.unwrap().is_none());
    assert!(
        !holding(&disk.durable, &canary).is_empty(),
        "the canary was never made durable"
    );

    let removed = backend.remove_byte_map_value(cid, 0, "chat", "message");
    assert!(removed.await.unwrap().is_some());
    let left = holding(&disk.durable, &canary);
    assert!(
        left.is_empty(),
        "a power cut after the delete returned would bring the canary back in {left:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn the_truncation_barrier_does_not_block_the_runtime() {
    let dir = fresh_dir("truncation_barrier_off_thread");
    std::fs::create_dir_all(&dir).unwrap();
    let mut slot = FileSlot::open(dir.join("store.ckv1")).unwrap();
    // Unsynced bytes, so the barrier has work to do.
    slot.write_at(0, &vec![7; 8 << 20]).unwrap();
    slot.set_len(4 << 20).unwrap();

    let ticks = Arc::new(AtomicUsize::new(0));
    let ticker = tokio::spawn({
        let ticks = ticks.clone();
        async move {
            loop {
                let _ = ticks.fetch_add(1, Ordering::SeqCst);
                tokio::task::yield_now().await;
            }
        }
    });
    // A single-threaded runtime: the ticker runs only while this task is suspended.
    slot.settle_truncation().await.unwrap();
    let seen = ticks.load(Ordering::SeqCst);
    ticker.abort();
    assert!(seen > 0, "the barrier held the runtime's only thread");
    let _ = std::fs::remove_dir_all(&dir);
}
