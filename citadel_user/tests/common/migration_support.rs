#![allow(dead_code)] // each suite uses its own subset
//! Homes whose accounts are still whole-account files, and a disk that dies at a chosen write.

use crate::hooked_slots::{hooked_slot, SlotHooks};
use crate::server_accounts::{cheap_argon, file_backend, fresh_dir, manager, register};
use async_trait::async_trait;
use citadel_kv::IoError;
use citadel_user::backend::file_io::{AsyncStreamWriter, DirEntry, FileIO, FileStat};
use citadel_user::backend::file_io_backend::FileIOBackend;
use citadel_user::backend::kv::SlotFile;
use citadel_user::backend::std_file_io::StdFileIO;
use citadel_user::backend::BackendConnection;
use citadel_user::misc::AccountError;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

pub type Backend = FileIOBackend<
    citadel_crypt::ratchets::stacked::StackedRatchet,
    citadel_crypt::ratchets::stacked::StackedRatchet,
>;

pub async fn connect(dir: &Path, io: Arc<dyn FileIO>) -> Result<Backend, AccountError> {
    let mut backend = Backend::new(format!("{}/", dir.display()), io);
    backend.connect().await.map(|()| backend)
}

pub async fn values(backend: &Backend, cid: u64) -> HashMap<String, Vec<u8>> {
    backend
        .get_byte_map_values_by_key(cid, 0, "chat")
        .await
        .unwrap()
}

/// Every file under `dir` with the extension `ext`.
pub fn files_with(dir: &Path, ext: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.extend(files_with(&path, ext));
        } else if path.extension().is_some_and(|found| found == ext) {
            out.push(path);
        }
    }
    out
}

/// A home holding one registered account with byte-map values, every account in it a
/// whole-account file as the release before record stores wrote them.
pub async fn legacy_home(tag: &str) -> (PathBuf, u64, HashMap<String, Vec<u8>>) {
    let dir = fresh_dir(tag);
    let (cid, records) = {
        let mgr = manager(file_backend(&dir), cheap_argon()).await;
        let (cid, _) = register(&mgr, &format!("u{}", tag.len()), "password123").await;
        let handler = mgr.get_persistence_handler();
        for (peer, sub, value) in [(0, "page 1", "a"), (0, "count", "1"), (9, "other", "b")] {
            let stored = handler.store_byte_map_value(cid, peer, "chat", sub, value.into());
            let _ = stored.await.unwrap();
        }
        let mut records = Vec::new();
        for slot in files_with(&dir, "ckv0") {
            let stem: u64 = slot.file_stem().unwrap().to_str().unwrap().parse().unwrap();
            let record = handler.stored_account_record(stem).await.unwrap().unwrap();
            records.push((slot.with_extension(""), record));
        }
        (cid, records)
    };
    for (stem, record) in records {
        for ext in ["ckv0", "ckv1"] {
            std::fs::remove_file(stem.with_extension(ext)).unwrap();
        }
        std::fs::write(stem.with_extension("hca"), record).unwrap();
    }
    let expected = HashMap::from([
        ("page 1".to_string(), b"a".to_vec()),
        ("count".to_string(), b"1".to_vec()),
    ]);
    (dir, cid, expected)
}

/// How many writes a disk takes before it dies, and whether it corrupts the large ones: an
/// account's records, not the small frame that marks a store migrated.
pub struct Budget {
    left: AtomicUsize,
    crashed: AtomicBool,
    corrupt: AtomicBool,
}

impl Budget {
    pub fn new(writes: usize) -> Arc<Self> {
        let (crashed, corrupt) = (AtomicBool::new(false), AtomicBool::new(false));
        Arc::new(Self {
            left: AtomicUsize::new(writes),
            crashed,
            corrupt,
        })
    }
    pub fn crashed(&self) -> bool {
        self.crashed.load(Ordering::SeqCst)
    }
    pub fn corrupt(&self, corrupt: bool) {
        self.corrupt.store(corrupt, Ordering::SeqCst);
    }
    fn step(&self) -> Result<(), IoError> {
        if self.crashed() || self.left.fetch_sub(1, Ordering::SeqCst) <= 1 {
            self.crashed.store(true, Ordering::SeqCst);
            return Err(IoError::new("the process died"));
        }
        Ok(())
    }
    fn io(&self) -> Result<(), AccountError> {
        self.step().map_err(|err| AccountError::msg(err.message))
    }
}

impl SlotHooks for Budget {
    fn on_write(&self, len: usize) -> Result<bool, IoError> {
        self.step()
            .map(|()| len > 1024 && self.corrupt.load(Ordering::SeqCst))
    }
    fn settle_delay(&self) -> Option<std::time::Duration> {
        None
    }
    fn on_barrier(&self) -> Result<(), IoError> {
        self.step()
    }
}

/// The real disk, every write of which spends `budget`.
pub struct Crashing(Arc<Budget>);

impl Crashing {
    pub fn new(budget: Arc<Budget>) -> Self {
        Self(budget)
    }
}

#[async_trait]
impl FileIO for Crashing {
    async fn create_dir_all(&self, path: &str) -> Result<(), AccountError> {
        StdFileIO.create_dir_all(path).await
    }
    async fn write_file(&self, path: &str, data: &[u8]) -> Result<(), AccountError> {
        self.0.io()?;
        StdFileIO.write_file(path, data).await
    }
    async fn read_file(&self, path: &str) -> Result<Vec<u8>, AccountError> {
        StdFileIO.read_file(path).await
    }
    async fn remove_file(&self, path: &str) -> Result<(), AccountError> {
        self.0.io()?;
        StdFileIO.remove_file(path).await
    }
    async fn remove_dir_all(&self, path: &str) -> Result<(), AccountError> {
        self.0.io()?;
        StdFileIO.remove_dir_all(path).await
    }
    async fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>, AccountError> {
        StdFileIO.read_dir(path).await
    }
    async fn exists(&self, path: &str) -> Result<bool, AccountError> {
        StdFileIO.exists(path).await
    }
    async fn stat(&self, path: &str) -> Result<FileStat, AccountError> {
        StdFileIO.stat(path).await
    }
    async fn read_range(
        &self,
        path: &str,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, AccountError> {
        StdFileIO.read_range(path, offset, len).await
    }
    async fn create_streaming_writer(
        &self,
        path: &str,
    ) -> Result<Box<dyn AsyncStreamWriter>, AccountError> {
        self.0.io()?;
        let inner = StdFileIO.create_streaming_writer(path).await?;
        Ok(Box::new(Flipping {
            inner,
            budget: self.0.clone(),
        }))
    }
    async fn open_slot(&self, path: &str) -> Result<Box<dyn SlotFile>, AccountError> {
        self.0.io()?;
        hooked_slot(path, self.0.clone())
    }
}

/// A streamed file whose chunks spend the budget, and are corrupted while it says so.
struct Flipping {
    inner: Box<dyn AsyncStreamWriter>,
    budget: Arc<Budget>,
}

#[async_trait]
impl AsyncStreamWriter for Flipping {
    async fn write_chunk(&mut self, data: &[u8]) -> Result<(), AccountError> {
        self.budget.io()?;
        let mut data = data.to_vec();
        if self.budget.corrupt.load(Ordering::SeqCst) {
            data[0] ^= 1;
        }
        self.inner.write_chunk(&data).await
    }
    async fn finish(self: Box<Self>) -> Result<(), AccountError> {
        self.budget.io()?;
        self.inner.finish().await
    }
}
