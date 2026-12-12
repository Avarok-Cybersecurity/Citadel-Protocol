//! The objects a node holds for others, moved from one store of a device to another.

use super::receiving_node::{Node, CID};
use citadel_types::crypto::SecurityLevel;
use citadel_types::proto::TransferType;
use citadel_user::backend::held_objects::HeldObject;
use citadel_user::backend::BackendType;

fn held_at(path: &str) -> TransferType {
    TransferType::RemoteEncryptedVirtualFilesystem {
        virtual_path: path.into(),
        security_level: SecurityLevel::Standard,
    }
}

/// Every object is listed with what giving it back needs, and nothing else is.
pub async fn held_objects_are_listed_with_their_records(backend: BackendType) {
    let node = Node::over(backend).await;
    let store = node.backend.file_store().unwrap();
    assert!(store.held_objects().await.unwrap().is_empty());
    let groups = [vec![1; 700], vec![2; 700], vec![3; 90]];
    for path in ["/notes.txt", "/photos/2026/cat.png"] {
        node.receive(held_at(path), "object", &groups, 3)
            .await
            .unwrap();
    }
    // A received file is not an object held for anyone.
    node.receive(TransferType::FileTransfer, "plain.txt", &groups, 3)
        .await
        .unwrap();
    let mut held = store.held_objects().await.unwrap();
    held.sort_by(|a, b| a.path.cmp(&b.path));
    let named: Vec<_> = held.iter().map(|o| (o.owner, o.path.as_str())).collect();
    assert_eq!(named, [(CID, "/notes.txt"), (CID, "/photos/2026/cat.png")]);
    let cat = &held[1];
    assert_eq!((cat.len, cat.group_len), (1490, Some(700)));
    let record = cat.record().unwrap().unwrap();
    let (metadata, group_len) = HeldObject::read_record(record).unwrap();
    let TransferType::RemoteEncryptedVirtualFilesystem { virtual_path, .. } =
        metadata.transfer_type
    else {
        panic!("the record forgot what the object is");
    };
    assert_eq!(virtual_path.to_string_lossy(), "/photos/2026/cat.png");
    assert_eq!((metadata.group_count, group_len), (3, Some(700)));
    let file = store.held_object_file(CID, &cat.path).unwrap();
    assert_eq!(store.io.read_file(&file).await.unwrap(), groups.concat());
}

/// Removing one leaves the rest, and a path outside the owner's filesystem names none.
pub async fn a_held_object_is_removed_alone(backend: BackendType) {
    let node = Node::over(backend).await;
    let store = node.backend.file_store().unwrap();
    for path in ["/a.txt", "/b.txt"] {
        node.receive(held_at(path), "object", &[vec![7; 10]], 1)
            .await
            .unwrap();
    }
    let removed = store.held_object_file(CID, "/a.txt").unwrap();
    store.remove_held_object(CID, "/a.txt").await.unwrap();
    for left in [removed.clone(), format!("{removed}.vxe")] {
        assert!(!store.io.exists(&left).await.unwrap(), "{left} is left");
    }
    assert!(store.held_object(CID, "/a.txt").await.unwrap().is_none());
    assert!(store.held_object(CID, "/b.txt").await.unwrap().is_some());
    assert!(store.held_object(CID, "/../8/a.txt").await.is_err());
    assert!(store.remove_held_object(CID, "/../8/a.txt").await.is_err());
}
