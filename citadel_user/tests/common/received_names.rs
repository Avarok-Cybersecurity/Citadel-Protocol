//! What a received file is called, and that it never takes another's place, over whichever store.

use crate::received_objects::{groups, name_of};
use crate::receiving_node::{announced, where_it_went, Node};
use citadel_io::tokio::sync::mpsc::{channel, unbounded_channel};
use citadel_types::proto::TransferType;
use citadel_user::backend::BackendType;
use std::path::PathBuf;

/// Where `node` put an object of `name` that it asked its holder for.
async fn pull(node: &Node, name: &str, group: &[u8]) -> PathBuf {
    let metadata = announced(TransferType::FileTransfer, name, &[group.to_vec()], 1);
    // The object's one group, queued before the backend starts reading.
    let (groups_tx, groups_rx) = channel(1);
    groups_tx.try_send(group.to_vec()).unwrap();
    let (status_tx, mut status_rx) = unbounded_channel();
    let handler = node.accounts.get_persistence_handler();
    let pulled = handler.stream_pulled_object_to_backend(groups_rx, &metadata, status_tx);
    pulled.await.unwrap();
    where_it_went(&mut status_rx).await
}

/// Two files sent under one name are two files, whoever sent them.
pub async fn a_second_file_of_a_name_is_kept_beside_the_first(backend: BackendType) {
    let node = Node::over(backend).await;
    let longest = format!("{}.png", "n".repeat(251));
    for (name, second) in [
        ("photo.png", "photo (1).png".to_string()),
        (longest.as_str(), format!("{} (1).png", "n".repeat(247))),
    ] {
        let mut kept = Vec::new();
        for content in [b"first", b"again"] {
            let sent = [content.to_vec()];
            let path = node.receive(TransferType::FileTransfer, name, &sent, 1);
            kept.push((path.await.unwrap(), content));
        }
        assert_eq!(name_of(&kept[0].0), name);
        assert_eq!(name_of(&kept[1].0), second);
        for (path, content) in kept {
            assert_eq!(node.file(&path).await.unwrap(), content, "{path:?}");
        }
    }
}

/// The name is taken from when a file begins to arrive, not from when it is there, and whatever
/// its letters' case, which a disk may not tell apart.
pub async fn files_arriving_together_do_not_share_a_name(backend: BackendType) {
    let node = Node::over(backend).await;
    let sent = [
        ("photo.png", [vec![1; 10]]),
        ("Photo.PNG", [vec![2; 10]]),
        ("photo.png", [vec![3; 10]]),
    ];
    let arriving = sent
        .iter()
        .map(|(name, groups)| node.receive(TransferType::FileTransfer, name, groups, 1));
    let paths = futures::future::join_all(arriving).await;
    let mut names = Vec::new();
    for (path, (_, groups)) in paths.into_iter().zip(&sent) {
        let path = path.unwrap();
        assert_eq!(node.file(&path).await.unwrap(), groups[0]);
        names.push(name_of(&path).to_lowercase());
    }
    names.sort();
    names.dedup();
    assert_eq!(names.len(), 3, "{names:?}");
}

/// A transfer that broke off kept nothing, so the file sent again is not a second one.
pub async fn a_file_sent_again_after_it_broke_off_has_its_own_name(backend: BackendType) {
    let node = Node::over(backend).await;
    let file = TransferType::FileTransfer;
    for _ in 0..2 {
        let broken = node.receive(file.clone(), "a.bin", &groups()[..2], 3).await;
        assert!(broken.is_err());
    }
    let path = node.receive(file, "a.bin", &groups(), 3).await.unwrap();
    assert_eq!(name_of(&path), "a.bin");
    assert_eq!(node.received_names().await, ["a.bin"]);
}

/// A copy fetched from its holder is a cache: it replaces the last copy, and never a file that
/// was sent here.
pub async fn a_fetched_copy_replaces_the_last_copy_only(backend: BackendType) {
    let node = Node::over(backend).await;
    let sent = [b"sent".to_vec()];
    let received = node.receive(TransferType::FileTransfer, "a.txt", &sent, 1);
    let received = received.await.unwrap();
    let first = pull(&node, "a.txt", b"old").await;
    let second = pull(&node, "a.txt", b"new").await;
    assert_eq!(first, second);
    assert_eq!(node.file(&second).await.unwrap(), b"new");
    assert_eq!(node.file(&received).await.unwrap(), b"sent");
    assert_eq!(node.received_names().await, ["a.txt"]);
}

/// Nothing is overwritten, whoever put it there: the transfer fails, and can be sent again.
pub async fn a_file_put_there_meanwhile_is_not_overwritten(backend: BackendType) {
    let node = Node::over(backend).await;
    let metadata = announced(TransferType::FileTransfer, "a.txt", &[b"sent".to_vec()], 1);
    // The object's one group, sent once the store has begun.
    let (groups_tx, groups_rx) = channel(1);
    let (status_tx, mut status_rx) = unbounded_channel();
    let handler = node.accounts.get_persistence_handler();
    let arriving = handler.stream_object_to_backend(groups_rx, &metadata, status_tx);
    let meanwhile = async {
        let path = where_it_went(&mut status_rx).await;
        let io = node.backend.file_store().unwrap().io;
        io.write_file(&path.to_string_lossy(), b"mine")
            .await
            .unwrap();
        groups_tx.send(b"sent".to_vec()).await.unwrap();
        path
    };
    let (stored, path) = futures::future::join(arriving, meanwhile).await;
    assert!(stored.unwrap_err().to_string().contains("took the name"));
    assert_eq!(node.file(&path).await.unwrap(), b"mine");
    assert_eq!(node.received_names().await, ["a.txt"]);
}
