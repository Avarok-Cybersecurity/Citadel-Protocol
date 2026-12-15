//! Account record stores in the browser: slot files over OPFS sync access handles and over
//! IndexedDB chunk images, kept across reopening and compaction; whole-account files migrated
//! there; and an IndexedDB store copied to OPFS, verified.
//!
//! Run by `ci/browser-store-test.sh`, in a dedicated Worker as the in-page agent runs.

#![cfg(all(target_family = "wasm", feature = "browser-storage"))]

use citadel_crypt::ratchets::stacked::StackedRatchet;
use citadel_kv::{Batch, BlockIo, CompactionPolicy, IoError, Purge, Store};
use citadel_user::backend::browser::{IdbFileIO, OpfsFileIO};
use citadel_user::backend::file_io::FileIO;
use citadel_user::backend::file_io_backend::FileIOBackend;
use citadel_user::backend::kv::store_copy::{copy_file_store, finish_file_store_copy, StoreCopy};
use citadel_user::backend::kv::SlotFile;
use citadel_user::backend::BackendConnection;
use citadel_user::serialization::SyncIO;
use std::sync::Arc;
use wasm_bindgen::prelude::*;
use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_dedicated_worker);

type Account = citadel_user::prelude::ClientNetworkAccount<StackedRatchet, StackedRatchet>;

fn fresh(kind: &str) -> String {
    format!("{kind}-{}", uuid::Uuid::new_v4())
}

struct Slot(Box<dyn SlotFile>);

impl BlockIo for Slot {
    fn len(&self) -> Result<u64, IoError> {
        self.0.len()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), IoError> {
        self.0.read_at(offset, buf)
    }
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), IoError> {
        self.0.write_at(offset, data)
    }
    fn set_len(&mut self, len: u64) -> Result<(), IoError> {
        self.0.set_len(len)
    }
    fn flush(&mut self) -> Result<(), IoError> {
        self.0.flush()
    }
}

/// Small enough that a few commits compact, so truncation and the other slot are exercised.
const POLICY: CompactionPolicy = CompactionPolicy {
    min_bytes: 8192,
    waste_num: 1,
    waste_den: 2,
    snapshot_frame_bytes: 1024,
    purge: Purge::Nothing,
};

async fn store(io: &dyn FileIO, home: &str) -> Store<Slot> {
    let (first, second) = (format!("{home}/s.ckv0"), format!("{home}/s.ckv1"));
    let slots = [
        Slot(io.open_slot(&first).await.unwrap()),
        Slot(io.open_slot(&second).await.unwrap()),
    ];
    Store::open(slots, POLICY).unwrap().0
}

async fn settle(store: &mut Store<Slot>) {
    let (slots, active) = store.slots_mut();
    slots[active].0.settle().await.unwrap();
    slots[1 - active].0.settle().await.unwrap();
}

/// Writes 200 versions of 20 keys (compacting many times), reopening every 50 commits; gives
/// where.
async fn kept_across_reopening_and_compaction(io: &dyn FileIO) -> String {
    let home = fresh("slots");
    let mut opened = store(io, &home).await;
    for round in 0..200u32 {
        let mut batch = Batch::new();
        for key in 0..20u32 {
            let _ = batch.put(
                key.to_be_bytes().to_vec(),
                vec![(round % 251) as u8; 300 + key as usize],
            );
        }
        opened.commit(&batch).unwrap();
        settle(&mut opened).await;
        if round % 50 == 49 {
            drop(opened);
            opened = store(io, &home).await;
            for key in 0..20u32 {
                assert_eq!(
                    opened.get(&key.to_be_bytes()).unwrap(),
                    Some(vec![(round % 251) as u8; 300 + key as usize])
                );
            }
        }
    }
    home
}

#[wasm_bindgen_test]
async fn an_opfs_slot_keeps_its_records() {
    let _home = kept_across_reopening_and_compaction(&OpfsFileIO::new()).await;
}

#[wasm_bindgen(inline_js = r#"
export const records = (name) => new Promise((resolve, reject) => {
  const opening = indexedDB.open(name);
  opening.onerror = () => reject(opening.error);
  opening.onsuccess = () => {
    const db = opening.result;
    const count = db.transaction('files').objectStore('files').count();
    count.onsuccess = () => { db.close(); resolve(count.result); };
  };
});
"#)]
extern "C" {
    #[wasm_bindgen(catch)]
    async fn records(name: &str) -> Result<JsValue, JsValue>;
}

/// And a compaction leaves no chunk behind past a slot's end.
#[wasm_bindgen_test]
async fn an_indexeddb_slot_keeps_its_records() {
    let name = fresh("idb");
    let io = IdbFileIO::new(name.clone());
    let home = kept_across_reopening_and_compaction(&io).await;
    let mut expected = 0;
    for n in 0..2 {
        let len = io.stat(&format!("{home}/s.ckv{n}")).await.unwrap().len;
        expected += 1 + len.div_ceil(64 * 1024);
    }
    assert_eq!(
        records(&name).await.unwrap().as_f64(),
        Some(expected as f64)
    );
}

const FIXTURE: &[u8] = include_bytes!("fixtures/cnac-before-signing-key.bin");

async fn migrates(io: Arc<dyn FileIO>) {
    let account = Account::deserialize_from_vector(FIXTURE).unwrap();
    let kind = if account.is_personal() {
        "personal"
    } else {
        "impersonal"
    };
    let home = format!("{}/", fresh("home"));
    let whole = format!("{home}accounts/{kind}/{}.hca", account.get_cid());
    io.create_dir_all(&format!("{home}accounts/{kind}"))
        .await
        .unwrap();
    io.write_file(&whole, FIXTURE).await.unwrap();
    for start in 0..2 {
        let mut backend =
            FileIOBackend::<StackedRatchet, StackedRatchet>::new(home.clone(), io.clone());
        backend.connect().await.unwrap();
        assert!(backend.accounts_kept_on_whole_files().is_empty());
        let loaded = backend
            .get_cnac_by_cid(account.get_cid())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(loaded.get_username(), account.get_username());
        assert_eq!(
            io.exists(&whole).await.unwrap(),
            start == 0,
            "start {start}"
        );
    }
}

#[wasm_bindgen_test]
async fn a_whole_account_file_in_opfs_migrates() {
    migrates(Arc::new(OpfsFileIO::new())).await;
}

#[wasm_bindgen_test]
async fn a_whole_account_file_in_indexeddb_migrates() {
    migrates(Arc::new(IdbFileIO::new(fresh("idb")))).await;
}

#[wasm_bindgen_test]
async fn an_indexeddb_store_moves_to_opfs() {
    let (idb, opfs) = (IdbFileIO::new(fresh("idb")), OpfsFileIO::new());
    let (from, to) = (fresh("from"), fresh("to"));
    {
        let mut source = store(&idb, &from).await;
        let mut batch = Batch::new();
        let _ = batch.put(b"k".to_vec(), vec![9; 200_000]);
        source.commit(&batch).unwrap();
        settle(&mut source).await;
    }
    idb.write_file(&format!("{from}/config/settings"), b"kept")
        .await
        .unwrap();
    let copied = copy_file_store(&idb, &from, &opfs, &to).await.unwrap();
    // The second slot was never written, so IndexedDB holds nothing for it to copy.
    assert!(
        matches!(copied, StoreCopy::Copied { files: 2, .. }),
        "{copied:?}"
    );
    assert_eq!(
        copy_file_store(&idb, &from, &opfs, &to).await.unwrap(),
        StoreCopy::AlreadyCopied
    );
    assert_eq!(
        store(&opfs, &to).await.get(b"k").unwrap(),
        Some(vec![9; 200_000])
    );
    assert_eq!(
        opfs.read_file(&format!("{to}/config/settings"))
            .await
            .unwrap(),
        b"kept"
    );
    assert!(finish_file_store_copy(&idb, &from, &opfs, &to)
        .await
        .unwrap());
    assert!(!idb
        .exists(&format!("{from}/config/settings"))
        .await
        .unwrap());
}
