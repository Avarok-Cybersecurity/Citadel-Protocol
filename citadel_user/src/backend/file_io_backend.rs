//! # File I/O Backend
//!
//! A backend implementation that stores client data via the [`FileIO`] abstraction
//! while maintaining an in-memory cache for fast access. This supports both standard
//! filesystem and OPFS persistence through the same code path.

use crate::account_loader::load_cnac_files;
use crate::backend::account_write_order::AccountWriteOrder;
use crate::backend::file_io::{discard_interrupted_writes, FileIO};
use crate::backend::memory::MemoryBackend;
use crate::backend::stored_groups::{sealed_group_len, InGroupsOf};
use crate::backend::BackendConnection;
use crate::client_account::ClientNetworkAccount;
use crate::directory_store::DirectoryStore;
use crate::misc::{AccountError, CNACMetadata};
use crate::prelude::CNAC_SERIALIZED_EXTENSION;
use crate::serialization::SyncIO;
use async_trait::async_trait;
use citadel_crypt::ratchets::Ratchet;
use citadel_crypt::scramble::streaming_crypt_scrambler::ObjectSource;
use citadel_io::tokio;
use citadel_io::tokio_stream::StreamExt;
use citadel_types::proto::{ObjectTransferStatus, TransferType, VirtualObjectMetadata};
use citadel_types::user::MutualPeer;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};

/// A backend implementation that stores client data via the [`FileIO`] abstraction
/// while maintaining an in-memory cache for fast access.
pub struct FileIOBackend<R: Ratchet, Fcm: Ratchet> {
    memory_backend: MemoryBackend<R, Fcm>,
    directory_store: Option<DirectoryStore>,
    home_dir: String,
    file_io: Arc<dyn FileIO>,
    /// CIDs whose on-disk copy is known to be behind memory.
    ///
    /// The byte-map skips below decide "nothing changed" by comparing against
    /// the IN-MEMORY map — and memory is written before the file is, and is
    /// never rolled back when the write fails. So `memory == value` is not
    /// evidence that `disk == value`, and a caller retrying a failed `set` with
    /// the same bytes hit the skip and got `Ok` without the file ever being
    /// written. That turns a retry loop — whose entire purpose is to survive a
    /// transient I/O failure — into a silent no-op, and the change is gone after
    /// a restart while every caller was told it succeeded.
    ///
    /// A CID is marked when its save fails and cleared when one succeeds, so the
    /// skips are disabled for exactly as long as the file may be stale.
    stale_on_disk: Arc<parking_lot::RwLock<std::collections::HashSet<u64>>>,
    /// Each account's turn to write its file, so the file is always the latest snapshot.
    write_order: Arc<AccountWriteOrder>,
}

impl<R: Ratchet, Fcm: Ratchet> FileIOBackend<R, Fcm> {
    /// Creates a new `FileIOBackend` with the given home directory and file I/O implementation.
    pub fn new(home_dir: String, file_io: Arc<dyn FileIO>) -> Self {
        Self {
            home_dir,
            memory_backend: MemoryBackend::default(),
            directory_store: None,
            file_io,
            stale_on_disk: Arc::new(parking_lot::RwLock::new(std::collections::HashSet::new())),
            write_order: Arc::new(AccountWriteOrder::default()),
        }
    }
}

#[async_trait]
impl<R: Ratchet, Fcm: Ratchet> BackendConnection<R, Fcm> for FileIOBackend<R, Fcm> {
    async fn connect(&mut self) -> Result<(), AccountError> {
        let directory_store =
            crate::directory_store::setup_directories(self.home_dir.clone(), self.file_io.as_ref())
                .await?;
        discard_interrupted_writes(self.file_io.as_ref(), &self.home_dir).await?;
        let map = load_cnac_files(&directory_store, self.file_io.as_ref()).await?;
        *self.memory_backend.clients.get_mut() = map;
        self.directory_store = Some(directory_store);
        Ok(())
    }

    async fn is_connected(&self) -> Result<bool, AccountError> {
        Ok(true)
    }

    #[allow(unused_results)]
    async fn save_cnac(&self, cnac: &ClientNetworkAccount<R, Fcm>) -> Result<(), AccountError> {
        let cid = cnac.get_cid();
        // The snapshot is taken in the account's turn, so the write that lands last took it last.
        let _turn = self.write_order.turn(cid).await;
        self.write_in_turn(cnac).await?;
        self.memory_backend.save_cnac(cnac).await
    }

    async fn get_cnac_by_cid(
        &self,
        cid: u64,
    ) -> Result<Option<ClientNetworkAccount<R, Fcm>>, AccountError> {
        self.memory_backend.get_cnac_by_cid(cid).await
    }

    async fn cid_is_registered(&self, cid: u64) -> Result<bool, AccountError> {
        self.memory_backend.cid_is_registered(cid).await
    }

    async fn stored_account_record(&self, cid: u64) -> Result<Option<Vec<u8>>, AccountError> {
        self.stored_record(cid).await
    }

    async fn adopt_account_record(&self, record: Vec<u8>) -> Result<u64, AccountError> {
        self.adopt_record(record).await
    }

    async fn delete_cnac_by_cid(&self, cid: u64) -> Result<(), AccountError> {
        let (is_personal, peers) = {
            let read = self.memory_backend.clients.read();
            let cnac = read
                .get(&cid)
                .ok_or(AccountError::account_client_non_exists(cid))?;
            (
                cnac.is_personal(),
                cnac.get_hyperlan_peer_list().unwrap_or_default(),
            )
        };
        {
            // In the account's turn, so no write already under way puts the file back.
            let _turn = self.write_order.turn(cid).await;
            self.memory_backend.delete_cnac_by_cid(cid).await?;
            let path = self.generate_cnac_local_save_path(cid, is_personal);
            let path_str = path.to_string_lossy();
            self.file_io.remove_file(&path_str).await?;
        }
        self.write_order.forget(cid);
        // The memory backend removed the account from its peers' accounts; their files still
        // list it until they are written again, and would bring it back at the next load.
        for peer in peers {
            if self.memory_backend.cid_is_registered(peer).await? {
                self.save_cnac_by_cid(peer).await?;
            }
        }
        self.remove_virtual_dir(cid).await
    }

    async fn purge(&self) -> Result<usize, AccountError> {
        let paths = {
            let mut write = self.memory_backend.clients.write();
            write
                .drain()
                .map(|(cid, cnac)| self.generate_cnac_local_save_path(cid, cnac.is_personal()))
                .collect::<Vec<PathBuf>>()
        };

        let count = paths.len();

        for path in paths {
            let path_str = path.to_string_lossy();
            self.file_io.remove_file(&path_str).await?;
        }

        let home_dir = self.directory_store.as_ref().unwrap().home.as_str();
        self.file_io.remove_dir_all(home_dir).await?;

        Ok(count)
    }

    async fn get_registered_impersonal_cids(
        &self,
        limit: Option<i32>,
    ) -> Result<Option<Vec<u64>>, AccountError> {
        self.memory_backend
            .get_registered_impersonal_cids(limit)
            .await
    }

    async fn get_username_by_cid(&self, cid: u64) -> Result<Option<String>, AccountError> {
        self.memory_backend.get_username_by_cid(cid).await
    }

    async fn get_full_name_by_cid(&self, cid: u64) -> Result<Option<String>, AccountError> {
        self.memory_backend.get_full_name_by_cid(cid).await
    }

    async fn register_p2p_as_server(&self, cid0: u64, cid1: u64) -> Result<(), AccountError> {
        self.memory_backend
            .register_p2p_as_server(cid0, cid1)
            .await?;
        let (cnac0, cnac1) = {
            let read = self.memory_backend.clients.read();
            let cnac0 = read
                .get(&cid0)
                .cloned()
                .ok_or(AccountError::account_client_non_exists(cid0))?;
            let cnac1 = read
                .get(&cid1)
                .cloned()
                .ok_or(AccountError::account_client_non_exists(cid1))?;
            (cnac0, cnac1)
        };

        self.save_cnac(&cnac0).await?;
        self.save_cnac(&cnac1).await
    }

    async fn register_p2p_as_client(
        &self,
        session_cid: u64,
        peer_cid: u64,
        peer_username: String,
    ) -> Result<(), AccountError> {
        self.memory_backend
            .register_p2p_as_client(session_cid, peer_cid, peer_username)
            .await?;
        self.save_cnac_by_cid(session_cid).await
    }

    async fn deregister_p2p_as_server(&self, cid0: u64, cid1: u64) -> Result<(), AccountError> {
        self.memory_backend
            .deregister_p2p_as_server(cid0, cid1)
            .await?;
        let (cnac0, cnac1) = {
            let read = self.memory_backend.clients.read();
            let cnac0 = read
                .get(&cid0)
                .cloned()
                .ok_or(AccountError::account_client_non_exists(cid0))?;
            let cnac1 = read
                .get(&cid1)
                .cloned()
                .ok_or(AccountError::account_client_non_exists(cid1))?;
            (cnac0, cnac1)
        };

        self.save_cnac(&cnac0).await?;
        self.save_cnac(&cnac1).await
    }

    async fn deregister_p2p_as_client(
        &self,
        session_cid: u64,
        peer_cid: u64,
    ) -> Result<Option<MutualPeer>, AccountError> {
        let res = self
            .memory_backend
            .deregister_p2p_as_client(session_cid, peer_cid)
            .await?;
        self.save_cnac_by_cid(session_cid).await.map(|_| res)
    }

    async fn get_hyperlan_peer_list(
        &self,
        session_cid: u64,
    ) -> Result<Option<Vec<u64>>, AccountError> {
        self.memory_backend
            .get_hyperlan_peer_list(session_cid)
            .await
    }

    async fn get_client_metadata(
        &self,
        session_cid: u64,
    ) -> Result<Option<CNACMetadata>, AccountError> {
        self.memory_backend.get_client_metadata(session_cid).await
    }

    async fn get_clients_metadata(
        &self,
        limit: Option<i32>,
    ) -> Result<Vec<CNACMetadata>, AccountError> {
        self.memory_backend.get_clients_metadata(limit).await
    }

    async fn get_hyperlan_peer_by_cid(
        &self,
        session_cid: u64,
        peer_cid: u64,
    ) -> Result<Option<MutualPeer>, AccountError> {
        self.memory_backend
            .get_hyperlan_peer_by_cid(session_cid, peer_cid)
            .await
    }

    async fn hyperlan_peer_exists(
        &self,
        session_cid: u64,
        peer_cid: u64,
    ) -> Result<bool, AccountError> {
        self.memory_backend
            .hyperlan_peer_exists(session_cid, peer_cid)
            .await
    }

    async fn hyperlan_peers_are_mutuals(
        &self,
        session_cid: u64,
        peers: &[u64],
    ) -> Result<Vec<bool>, AccountError> {
        self.memory_backend
            .hyperlan_peers_are_mutuals(session_cid, peers)
            .await
    }

    async fn get_hyperlan_peers(
        &self,
        session_cid: u64,
        peers: &[u64],
    ) -> Result<Vec<MutualPeer>, AccountError> {
        self.memory_backend
            .get_hyperlan_peers(session_cid, peers)
            .await
    }

    async fn get_hyperlan_peer_list_as_server(
        &self,
        session_cid: u64,
    ) -> Result<Option<Vec<MutualPeer>>, AccountError> {
        self.memory_backend
            .get_hyperlan_peer_list_as_server(session_cid)
            .await
    }

    async fn synchronize_hyperlan_peer_list_as_client(
        &self,
        cnac: &ClientNetworkAccount<R, Fcm>,
        peers: Vec<MutualPeer>,
    ) -> Result<(), AccountError> {
        self.memory_backend
            .synchronize_hyperlan_peer_list_as_client(cnac, peers)
            .await?;
        self.save_cnac(cnac).await
    }

    async fn get_byte_map_value(
        &self,
        session_cid: u64,
        peer_cid: u64,
        key: &str,
        sub_key: &str,
    ) -> Result<Option<Vec<u8>>, AccountError> {
        self.memory_backend
            .get_byte_map_value(session_cid, peer_cid, key, sub_key)
            .await
    }

    async fn remove_byte_map_value(
        &self,
        session_cid: u64,
        peer_cid: u64,
        key: &str,
        sub_key: &str,
    ) -> Result<Option<Vec<u8>>, AccountError> {
        let res = self
            .memory_backend
            .remove_byte_map_value(session_cid, peer_cid, key, sub_key)
            .await?;
        // Nothing removed, nothing to persist. Each of these saves is a full
        // bincode of the account plus a whole-file overwrite, so a removal that
        // found no key used to cost exactly as much as one that found it.
        if res.is_none() && self.disk_is_current(session_cid) {
            return Ok(res);
        }
        self.save_cnac_by_cid(session_cid).await.map(|_| res)
    }

    async fn store_byte_map_value(
        &self,
        session_cid: u64,
        peer_cid: u64,
        key: &str,
        sub_key: &str,
        value: Vec<u8>,
    ) -> Result<Option<Vec<u8>>, AccountError> {
        // Rewriting the account file to store the value it already holds is the
        // same cost as storing a new one. The comparison is a HashMap lookup and
        // a memcmp against data already in memory; the write it can avoid is a
        // bincode of every key ever stored for this CID plus a full-file
        // overwrite. ILM re-stores unchanged tracker state per message, so this
        // is the ordinary case, not an edge one.
        let unchanged = matches!(
            self.memory_backend
                .get_byte_map_value(session_cid, peer_cid, key, sub_key)
                .await?,
            Some(existing) if existing == value
        );
        let res = self
            .memory_backend
            .store_byte_map_value(session_cid, peer_cid, key, sub_key, value)
            .await?;
        if unchanged && self.disk_is_current(session_cid) {
            return Ok(res);
        }
        self.save_cnac_by_cid(session_cid).await.map(|_| res)
    }

    async fn get_byte_map_values_by_key(
        &self,
        session_cid: u64,
        peer_cid: u64,
        key: &str,
    ) -> Result<HashMap<String, Vec<u8>>, AccountError> {
        // A READ. This used to call `save_cnac_by_cid` too, which serialises the
        // entire ClientNetworkAccount — `byte_map` and all — and overwrites the
        // account file. Reading changed nothing, so the write persisted nothing;
        // it just made every key listing cost a full-account rewrite. Its
        // single-value sibling `get_byte_map_value` never did this, which is
        // what identifies it as a slip rather than a decision.
        self.memory_backend
            .get_byte_map_values_by_key(session_cid, peer_cid, key)
            .await
    }

    async fn remove_byte_map_values_by_key(
        &self,
        session_cid: u64,
        peer_cid: u64,
        key: &str,
    ) -> Result<HashMap<String, Vec<u8>>, AccountError> {
        let res = self
            .memory_backend
            .remove_byte_map_values_by_key(session_cid, peer_cid, key)
            .await?;
        if res.is_empty() && self.disk_is_current(session_cid) {
            return Ok(res);
        }
        self.save_cnac_by_cid(session_cid).await.map(|_| res)
    }

    async fn stream_object_to_backend(
        &self,
        source: UnboundedReceiver<Vec<u8>>,
        sink_metadata: &VirtualObjectMetadata,
        status_tx: UnboundedSender<ObjectTransferStatus>,
    ) -> Result<(), AccountError> {
        let directory_store = self.directory_store.as_ref().unwrap();
        let is_virtual_file = matches!(
            sink_metadata.transfer_type,
            TransferType::RemoteEncryptedVirtualFilesystem { .. }
        );
        let metadata = sink_metadata.clone();
        let file_path = get_file_path(
            sink_metadata.cid,
            &sink_metadata.transfer_type,
            directory_store,
            Some(metadata.name.as_str()),
            self.file_io.as_ref(),
        )
        .await?;

        let file_path_str = file_path.to_string_lossy().to_string();
        log::debug!(target: "citadel", "Will stream object to {file_path_str}");

        let mut writer = self.file_io.create_streaming_writer(&file_path_str).await?;

        let _ = status_tx.send(ObjectTransferStatus::ReceptionBeginning(
            file_path.clone(),
            sink_metadata.clone(),
        ));

        if is_virtual_file {
            let metadata_path = get_revfs_file_metadata_path(&file_path);
            let metadata_path_str = metadata_path.to_string_lossy().to_string();
            let serialized = metadata.serialize_to_vector()?;
            self.file_io
                .write_file(&metadata_path_str, &serialized)
                .await?;
        }

        let mut stream = citadel_io::tokio_stream::wrappers::UnboundedReceiverStream::new(source);

        let mut total_bytes = 0usize;
        while let Some(chunk) = stream.next().await {
            log::debug!(target: "citadel", "Received {} byte chunk", chunk.len());
            total_bytes += chunk.len();
            if let Err(err) = writer.write_chunk(&chunk).await {
                let err_msg = format!("{err}");
                let _ = status_tx.send(ObjectTransferStatus::Fail(err_msg.clone()));
                return Err(AccountError::io(err_msg));
            }
        }

        writer.finish().await?;
        log::info!(target: "citadel", "Successfully wrote {total_bytes} bytes to {file_path_str}");

        Ok(())
    }

    async fn revfs_get_file_info(
        &self,
        cid: u64,
        virtual_path: std::path::PathBuf,
    ) -> Result<(Box<dyn ObjectSource>, VirtualObjectMetadata), AccountError> {
        let directory_store = self.directory_store.as_ref().unwrap();
        let file_path = get_file_path(
            cid,
            &TransferType::RemoteEncryptedVirtualFilesystem {
                virtual_path,
                security_level: Default::default(),
            },
            directory_store,
            None,
            self.file_io.as_ref(),
        )
        .await?;

        let metadata_path = get_revfs_file_metadata_path(&file_path);
        let metadata_path_str = metadata_path.to_string_lossy().to_string();
        let raw_metadata = self.file_io.read_file(&metadata_path_str).await?;
        let metadata: VirtualObjectMetadata =
            VirtualObjectMetadata::deserialize_from_owned_vector(raw_metadata)?;

        let source = InGroupsOf {
            object: stored_object(file_path, self.file_io.as_ref()).await?,
            group_len: sealed_group_len(&metadata),
        };
        Ok((Box::new(source), metadata))
    }

    async fn revfs_delete(
        &self,
        cid: u64,
        virtual_path: std::path::PathBuf,
    ) -> Result<(), AccountError> {
        let directory_store = self.directory_store.as_ref().unwrap();
        let file_path = get_file_path(
            cid,
            &TransferType::RemoteEncryptedVirtualFilesystem {
                virtual_path,
                security_level: Default::default(),
            },
            directory_store,
            None,
            self.file_io.as_ref(),
        )
        .await?;
        let metadata_path = get_revfs_file_metadata_path(&file_path);

        delete_paths(&[metadata_path, file_path], self.file_io.as_ref()).await
    }
}

impl<R: Ratchet, Fcm: Ratchet> FileIOBackend<R, Fcm> {
    /// `cnac`'s file, as the account is now. The caller holds the account's turn.
    async fn write_in_turn(&self, cnac: &ClientNetworkAccount<R, Fcm>) -> Result<(), AccountError> {
        let bytes = cnac.generate_proper_bytes()?;
        let path = self.generate_cnac_local_save_path(cnac.get_cid(), cnac.is_personal());
        self.file_io
            .write_file(&path.to_string_lossy(), &bytes)
            .await
    }

    async fn save_cnac_by_cid(&self, cid: u64) -> Result<(), AccountError> {
        // Looked up in the account's turn: while this waited, another agent's record may have
        // replaced the account (`adopt_record`), and the one from before must not come back.
        let _turn = self.write_order.turn(cid).await;
        let cnac = self
            .memory_backend
            .clients
            .read()
            .get(&cid)
            .cloned()
            .ok_or(AccountError::account_client_non_exists(cid))?;
        let outcome = self.write_in_turn(&cnac).await;
        // Record whether the file now matches memory — see `stale_on_disk`.
        match &outcome {
            Ok(()) => {
                let _ = self.stale_on_disk.write().remove(&cid);
            }
            Err(_) => {
                let _ = self.stale_on_disk.write().insert(cid);
            }
        }
        outcome
    }

    /// Removes the account's encrypted virtual filesystem, if it ever stored anything there.
    async fn remove_virtual_dir(&self, cid: u64) -> Result<(), AccountError> {
        let virtual_dir = self.directory_store.as_ref().unwrap().virtual_dir.as_str();
        let name = cid.to_string();
        let owned = self
            .file_io
            .read_dir(virtual_dir)
            .await?
            .into_iter()
            .find(|entry| {
                !entry.is_file
                    && Path::new(&entry.path).file_name() == Some(std::ffi::OsStr::new(&name))
            });
        match owned {
            Some(entry) => self.file_io.remove_dir_all(&entry.path).await,
            None => Ok(()),
        }
    }

    /// May a "nothing changed in memory" skip be trusted for this CID?
    ///
    /// Only when the file is known to match memory. After a failed save it does
    /// not, and the next identical write is the retry that has to reach the disk.
    fn disk_is_current(&self, cid: u64) -> bool {
        !self.stale_on_disk.read().contains(&cid)
    }

    fn generate_cnac_local_save_path(&self, cid: u64, is_personal: bool) -> PathBuf {
        let dirs = self.directory_store.as_ref().unwrap();
        if is_personal {
            PathBuf::from(format!(
                "{}{}.{}",
                dirs.nac_dir_personal.as_str(),
                cid,
                CNAC_SERIALIZED_EXTENSION
            ))
        } else {
            PathBuf::from(format!(
                "{}{}.{}",
                dirs.nac_dir_impersonal.as_str(),
                cid,
                CNAC_SERIALIZED_EXTENSION
            ))
        }
    }
}

/// A stored RE-VFS object as a source to send: the file itself where the SDK can open paths, its
/// bytes read through the store where it cannot (a browser's OPFS or IndexedDB).
#[cfg(not(target_family = "wasm"))]
async fn stored_object(
    path: PathBuf,
    _file_io: &dyn FileIO,
) -> Result<Box<dyn ObjectSource>, AccountError> {
    Ok(Box::new(path))
}

#[cfg(target_family = "wasm")]
async fn stored_object(
    path: PathBuf,
    file_io: &dyn FileIO,
) -> Result<Box<dyn ObjectSource>, AccountError> {
    let bytes = file_io.read_file(&path.to_string_lossy()).await?;
    Ok(Box::new(
        citadel_crypt::scramble::streaming_crypt_scrambler::BytesSource::from(bytes),
    ))
}

/// Ensures a sender-supplied file-transfer name cannot be used for path traversal.
///
/// The name must be non-empty and consist solely of normal path components (optionally `.`):
/// no root/prefix (absolute paths), and no `..` parent-directory components. Component-based
/// checking (rather than substring matching) correctly permits literal filenames that merely
/// contain ".." while rejecting actual traversal segments.
fn validate_file_transfer_name(name: &str) -> Result<(), AccountError> {
    use std::path::Component;
    if name.is_empty() {
        return Err(citadel_io::error!(
            citadel_io::ErrorCode::FileTransferNameEmpty
        ));
    }
    let safe = Path::new(name)
        .components()
        .all(|component| matches!(component, Component::Normal(_) | Component::CurDir));
    if !safe {
        return Err(citadel_io::error!(
            citadel_io::ErrorCode::FileTransferNameInvalid,
            citadel_io::Dbg(name.to_string())
        ));
    }
    Ok(())
}

async fn get_file_path(
    source_cid: u64,
    transfer_type: &TransferType,
    directory_store: &DirectoryStore,
    target_name: Option<&str>,
    file_io: &dyn FileIO,
) -> Result<PathBuf, AccountError> {
    match transfer_type {
        TransferType::FileTransfer => {
            let name = target_name.ok_or_else(|| {
                citadel_io::error!(citadel_io::ErrorCode::FileTransferNoTargetName)
            })?;
            // `name` is sender-supplied (VirtualObjectMetadata.name). Reject anything that is not a
            // relative path made solely of normal components, so it cannot escape the per-CID
            // transfer directory. `PathBuf::push` with an absolute component (`/etc/...`, `C:\...`)
            // replaces the base entirely, and `..` segments traverse upward — both are blocked here.
            validate_file_transfer_name(name)?;
            let save_path = directory_store.file_transfer_dir.as_str();
            let base_path_str = format!("{save_path}{source_cid}");
            file_io.create_dir_all(&base_path_str).await?;

            let mut base_path = PathBuf::from(base_path_str);
            base_path.push(name);
            Ok(base_path)
        }
        TransferType::RemoteEncryptedVirtualFilesystem { virtual_path, .. } => {
            let virtual_dir = &crate::misc::prepare_virtual_path(virtual_path);
            crate::misc::validate_virtual_path(virtual_dir)?;
            let save_path = directory_store.virtual_dir.as_str();
            let file_path =
                PathBuf::from(format!("{save_path}{source_cid}{}", virtual_dir.display()));
            let mut file_path_dir = file_path.clone();
            let _ = file_path_dir.pop();

            let dir_str = file_path_dir.to_string_lossy();
            file_io.create_dir_all(&dir_str).await?;
            Ok(file_path)
        }
    }
}

fn get_revfs_file_metadata_path<P: AsRef<Path>>(path: P) -> PathBuf {
    let mut metadata_path = format!("{}", path.as_ref().display());
    metadata_path.push_str(crate::misc::VIRTUAL_FILE_METADATA_EXT);
    crate::misc::prepare_virtual_path(metadata_path)
}

async fn delete_paths<T: AsRef<Path>>(
    paths: &[T],
    file_io: &dyn FileIO,
) -> Result<(), AccountError> {
    for path in paths {
        let path_str = path.as_ref().to_string_lossy();
        file_io.remove_file(&path_str).await?;
    }
    Ok(())
}

#[path = "file_io_backend_records.rs"]
mod records;

#[cfg(test)]
mod file_transfer_name_tests {
    use super::validate_file_transfer_name;

    #[test]
    fn accepts_plain_filenames() {
        for name in [
            "file.txt",
            "report.pdf",
            "my..weird..name.bin",
            "a/b/c.dat",
            "./rel.txt",
        ] {
            assert!(
                validate_file_transfer_name(name).is_ok(),
                "expected {name:?} to be accepted"
            );
        }
    }

    #[test]
    fn rejects_traversal_and_absolute() {
        let bad = [
            "",
            "../escape.txt",
            "../../etc/passwd",
            "a/../../b",
            "/etc/passwd",
            "/abs/path",
        ];
        for name in bad {
            assert!(
                validate_file_transfer_name(name).is_err(),
                "expected {name:?} to be rejected"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn rejects_windows_absolute() {
        assert!(validate_file_transfer_name(r"C:\\windows\\system32").is_err());
    }
}
