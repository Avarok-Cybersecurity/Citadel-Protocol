//! A node that objects are sent to, over whichever store it keeps files in.

use citadel_crypt::ratchets::stacked::StackedRatchet;
use citadel_io::tokio::sync::mpsc::{channel, unbounded_channel, UnboundedReceiver};
use citadel_types::proto::{
    object_length, ObjectId, ObjectTransferStatus, TransferType, VirtualObjectMetadata,
};
use citadel_user::account_manager::AccountManager;
use citadel_user::backend::BackendType;
use citadel_user::misc::AccountError;
use std::path::{Path, PathBuf};

pub const CID: u64 = 7;

pub struct Node {
    pub backend: BackendType,
    pub accounts: AccountManager<StackedRatchet, StackedRatchet>,
}

impl Node {
    pub async fn over(backend: BackendType) -> Self {
        let accounts = AccountManager::new(backend.clone(), None, None, None)
            .await
            .unwrap();
        Self { backend, accounts }
    }

    /// Receives `groups` of an object announced as `expected` groups; returns where it was put.
    pub async fn receive(
        &self,
        transfer_type: TransferType,
        name: &str,
        groups: &[Vec<u8>],
        expected: usize,
    ) -> Result<PathBuf, AccountError> {
        let metadata = announced(transfer_type, name, groups, expected);
        // Room for every group: the object is queued whole before the backend starts reading.
        let (groups_tx, groups_rx) = channel(groups.len().max(1));
        for group in groups {
            groups_tx.try_send(group.clone()).unwrap();
        }
        drop(groups_tx);
        let (status_tx, mut status_rx) = unbounded_channel();
        self.accounts
            .get_persistence_handler()
            .stream_object_to_backend(groups_rx, &metadata, status_tx)
            .await?;
        Ok(where_it_went(&mut status_rx).await)
    }

    pub async fn file(&self, path: &Path) -> Result<Vec<u8>, AccountError> {
        let store = self.backend.file_store().unwrap();
        store.io.read_file(&path.to_string_lossy()).await
    }

    /// The names in the directory of files the account received.
    pub async fn received_names(&self) -> Vec<String> {
        let store = self.backend.file_store().unwrap();
        let dir = format!("{}/transfers/{CID}", store.home.trim_end_matches('/'));
        let entries = store.io.read_dir(&dir).await.unwrap();
        entries
            .iter()
            .map(|entry| entry.path.rsplit(['/', '\\']).next().unwrap().to_string())
            .collect()
    }
}

pub fn announced(
    transfer_type: TransferType,
    name: &str,
    groups: &[Vec<u8>],
    expected: usize,
) -> VirtualObjectMetadata {
    VirtualObjectMetadata {
        name: name.into(),
        date_created: String::new(),
        author: String::new(),
        plaintext_length: object_length(groups.iter().map(|group| group.len() as u64).sum()),
        group_count: expected,
        object_id: ObjectId(u128::from(groups.len() as u64)),
        cid: CID,
        transfer_type,
    }
}

pub async fn where_it_went(status: &mut UnboundedReceiver<ObjectTransferStatus>) -> PathBuf {
    match status.recv().await {
        Some(ObjectTransferStatus::ReceptionBeginning(path, _)) => path,
        other => panic!("expected where the file went, got {other:?}"),
    }
}
