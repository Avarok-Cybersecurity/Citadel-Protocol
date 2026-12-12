//! What a node does with the objects sent to it, over whichever store it keeps files in.

use crate::receiving_node::{Node, CID};
use citadel_crypt::scramble::streaming_crypt_scrambler::ObjectSource;
use citadel_types::crypto::SecurityLevel;
use citadel_types::proto::{TransferType, VirtualObjectMetadata};
use citadel_user::backend::BackendType;
use std::path::Path;

/// `node`'s stored object at `path`, and the length it says it must be cut at.
async fn stored(node: &Node, path: &str) -> (Vec<u8>, Option<usize>, VirtualObjectMetadata) {
    let handler = node.accounts.get_persistence_handler();
    let (mut source, metadata) = handler.revfs_get_file_info(CID, path.into()).await.unwrap();
    let bytes = read_all(source.as_mut()).await;
    (bytes, source.required_group_size(), metadata)
}

pub fn name_of(path: &Path) -> String {
    path.file_name().unwrap().to_string_lossy().into_owned()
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
    let (bytes, cut_at, metadata) = stored(&node, "/docs/a.bin").await;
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
        assert_eq!(name_of(&path), stored, "{sent:?}");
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
    let (bytes, cut_at, _) = stored(&node, "/docs/odd.bin").await;
    assert!(bytes == groups.concat());
    assert_eq!(cut_at, Some(70_000));
}
