//! What a node does with the objects sent to it, over whichever store it keeps files in.

use citadel_crypt::ratchets::stacked::StackedRatchet;
use citadel_crypt::scramble::streaming_crypt_scrambler::ObjectSource;
use citadel_io::tokio::sync::mpsc::unbounded_channel;
use citadel_types::crypto::SecurityLevel;
use citadel_types::proto::{ObjectId, ObjectTransferStatus, TransferType, VirtualObjectMetadata};
use citadel_user::account_manager::AccountManager;
use citadel_user::backend::BackendType;
use citadel_user::misc::AccountError;
use std::path::{Path, PathBuf};

pub const CID: u64 = 7;

pub struct Node {
    backend: BackendType,
    accounts: AccountManager<StackedRatchet, StackedRatchet>,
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
        let metadata = VirtualObjectMetadata {
            name: name.into(),
            date_created: String::new(),
            author: String::new(),
            plaintext_length: groups.iter().map(Vec::len).sum(),
            group_count: expected,
            object_id: ObjectId(u128::from(groups.len() as u64)),
            cid: CID,
            transfer_type,
        };
        let (groups_tx, groups_rx) = unbounded_channel();
        for group in groups {
            groups_tx.send(group.clone()).unwrap();
        }
        drop(groups_tx);
        let (status_tx, mut status_rx) = unbounded_channel();
        self.accounts
            .get_persistence_handler()
            .stream_object_to_backend(groups_rx, &metadata, status_tx)
            .await?;
        match status_rx.recv().await {
            Some(ObjectTransferStatus::ReceptionBeginning(path, _)) => Ok(path),
            other => panic!("expected where the file went, got {other:?}"),
        }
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

    /// The stored object at `path`, and the length it says it must be cut at.
    async fn stored(&self, path: &str) -> (Vec<u8>, Option<usize>, VirtualObjectMetadata) {
        let (mut source, metadata) = self
            .accounts
            .get_persistence_handler()
            .revfs_get_file_info(CID, path.into())
            .await
            .unwrap();
        (
            read_all(source.as_mut()).await,
            source.required_group_size(),
            metadata,
        )
    }
}

async fn read_all(source: &mut dyn ObjectSource) -> Vec<u8> {
    match source.try_get_async_stream() {
        Some(stream) => {
            let mut stream = stream.unwrap();
            let len = stream.length() as usize;
            let half = stream.next_exact(len / 2).await.unwrap();
            let rest = stream.next_exact(len - len / 2).await.unwrap();
            [half, rest].concat()
        }
        None => {
            let mut out = Vec::new();
            let mut stream = source.try_get_stream().unwrap();
            let _read = std::io::Read::read_to_end(&mut stream, &mut out).unwrap();
            out
        }
    }
}

fn revfs(path: &str) -> TransferType {
    TransferType::RemoteEncryptedVirtualFilesystem {
        virtual_path: path.into(),
        security_level: SecurityLevel::Standard,
    }
}

pub fn groups() -> Vec<Vec<u8>> {
    vec![vec![1; 1_500_000], vec![2; 1_500_000], vec![3; 11]]
}

pub async fn a_file_is_stored_whole(backend: BackendType) {
    let node = Node::over(backend).await;
    let path = node
        .receive(TransferType::FileTransfer, "a.bin", &groups(), 3)
        .await
        .unwrap();
    assert!(node.file(&path).await.unwrap() == groups().concat());
    // An empty file is one empty group.
    let empty = node
        .receive(TransferType::FileTransfer, "empty", &[vec![]], 1)
        .await
        .unwrap();
    assert_eq!(node.file(&empty).await.unwrap(), b"");
}

/// The sender vanished, or a group did not open: no file, and what it would have replaced stays.
pub async fn a_transfer_that_ends_early_stores_nothing(backend: BackendType) {
    let node = Node::over(backend).await;
    let file = TransferType::FileTransfer;
    let err = node.receive(file.clone(), "a.bin", &groups()[..2], 3).await;
    let err = err.unwrap_err().to_string();
    assert!(err.contains("ended after 2 of 3 groups"), "{err}");
    assert_eq!(node.received_names().await, Vec::<String>::new());

    let before = vec![vec![9; 100], vec![8; 3]];
    let kept = revfs("/docs/a.bin");
    node.receive(kept.clone(), "a.bin", &before, 2)
        .await
        .unwrap();
    node.receive(kept, "a.bin", &groups()[..1], 3)
        .await
        .unwrap_err();
    let (bytes, cut_at, metadata) = node.stored("/docs/a.bin").await;
    assert_eq!(bytes, before.concat());
    assert_eq!((cut_at, metadata.group_count), (Some(100), 2));
}

/// The sender chooses the name; it is a name here, not a path, and shows as what it is.
pub async fn a_hostile_name_is_made_safe_or_refused(backend: BackendType) {
    let node = Node::over(backend).await;
    let long = "n".repeat(400);
    for (sent, stored) in [
        ("report\u{202E}gpj.exe", "reportgpj.exe"),
        ("CON.txt", "_CON.txt"),
        ("a/b/c.txt", "c.txt"),
        ("a\\b\\d.txt", "d.txt"),
        (long.as_str(), &long[..255]),
    ] {
        let path = node
            .receive(TransferType::FileTransfer, sent, &[b"x".to_vec()], 1)
            .await
            .unwrap_or_else(|err| panic!("{sent:?}: {err}"));
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        assert_eq!(name, stored, "{sent:?}");
        assert_eq!(node.file(&path).await.unwrap(), b"x");
    }
    for sent in ["", "..", "../../accounts/personal/7.hca", "/etc/passwd"] {
        let refused = node
            .receive(TransferType::FileTransfer, sent, &[b"x".to_vec()], 1)
            .await;
        assert!(refused.is_err(), "{sent:?} was stored at {refused:?}");
    }
}

/// A holder keeps an object in groups of whatever length its owner chose, and says which.
pub async fn a_stored_object_is_cut_as_it_arrived(backend: BackendType) {
    let node = Node::over(backend).await;
    let groups = vec![vec![1; 70_000], vec![2; 70_000], vec![3; 5]];
    node.receive(revfs("/docs/odd.bin"), "odd.bin", &groups, 3)
        .await
        .unwrap();
    let (bytes, cut_at, _) = node.stored("/docs/odd.bin").await;
    assert!(bytes == groups.concat());
    assert_eq!(cut_at, Some(70_000));
}
