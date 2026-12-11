//! # File I/O Backend
//!
//! A backend implementation that stores client data via the [`FileIO`] abstraction
//! while maintaining an in-memory cache for fast access. This supports both standard
//! filesystem and OPFS persistence through the same code path.

use crate::account_loader::load_cnac_files;
use crate::backend::account_write_order::AccountWriteOrder;
use crate::backend::file_io::{discard_interrupted_writes, FileIO};
use crate::backend::file_store::PULLED_SUBDIR;
use crate::backend::memory::MemoryBackend;
use crate::backend::received_names::ReceivedNames;
use crate::backend::received_object::{AtPath, Received, Reception};
use crate::backend::stored_groups::{self, InGroupsOf};
use crate::backend::BackendConnection;
use crate::client_account::ClientNetworkAccount;
use crate::directory_store::DirectoryStore;
use crate::file_names::sanitize_file_name;
use crate::misc::{AccountError, CNACMetadata};
use crate::prelude::CNAC_SERIALIZED_EXTENSION;
use async_trait::async_trait;
use citadel_crypt::ratchets::Ratchet;
use citadel_crypt::scramble::streaming_crypt_scrambler::ObjectSource;
use citadel_io::tokio;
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
    received_names: ReceivedNames,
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
            received_names: ReceivedNames::default(),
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
        let bytes = cnac.generate_proper_bytes()?;
        let path = self.generate_cnac_local_save_path(cid, cnac.is_personal());
        let path_str = path.to_string_lossy();
        self.file_io.write_file(&path_str, &bytes).await?;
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
        self.remove_files_of(cid).await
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
        let (store, transfer_type) = (self.file_io.as_ref(), &sink_metadata.transfer_type);
        if let TransferType::RemoteEncryptedVirtualFilesystem { virtual_path, .. } = transfer_type {
            let path = self.virtual_path(sink_metadata.cid, virtual_path).await?;
            let received = self.store_at(&path, AtPath::Replace, source, sink_metadata, status_tx);
            let received = received.await?;
            // Once the object is there: a transfer that ends early leaves the record of the object
            // it would have replaced, which is still the one stored.
            let record = stored_groups::to_record(sink_metadata, received.group_len)?;
            let metadata_path = get_revfs_file_metadata_path(&path);
            return store
                .write_file(&metadata_path.to_string_lossy(), &record)
                .await;
        }
        let (dir, name) = self.received_dir(sink_metadata, "").await?;
        let held = self.received_names.hold(store, &dir, &name).await?;
        let received = self.store_at(&held.path, AtPath::Keep, source, sink_metadata, status_tx);
        received.await.map(drop)
    }

    async fn stream_pulled_object_to_backend(
        &self,
        source: UnboundedReceiver<Vec<u8>>,
        sink_metadata: &VirtualObjectMetadata,
        status_tx: UnboundedSender<ObjectTransferStatus>,
    ) -> Result<(), AccountError> {
        let (dir, name) = self
            .received_dir(sink_metadata, &format!("{PULLED_SUBDIR}/"))
            .await?;
        let path = dir.join(name);
        let received = self.store_at(&path, AtPath::Replace, source, sink_metadata, status_tx);
        received.await.map(drop)
    }

    async fn revfs_get_file_info(
        &self,
        cid: u64,
        virtual_path: std::path::PathBuf,
    ) -> Result<(Box<dyn ObjectSource>, VirtualObjectMetadata), AccountError> {
        let file_path = self.virtual_path(cid, &virtual_path).await?;

        let metadata_path = get_revfs_file_metadata_path(&file_path);
        let metadata_path_str = metadata_path.to_string_lossy().to_string();
        let record = self.file_io.read_file(&metadata_path_str).await?;
        let (metadata, group_len) = stored_groups::from_record(record)?;
        let source = InGroupsOf {
            object: stored_object(file_path, &self.file_io).await?,
            group_len,
        };
        Ok((Box::new(source), metadata))
    }

    async fn revfs_delete(
        &self,
        cid: u64,
        virtual_path: std::path::PathBuf,
    ) -> Result<(), AccountError> {
        let file_path = self.virtual_path(cid, &virtual_path).await?;
        let metadata_path = get_revfs_file_metadata_path(&file_path);

        delete_paths(&[metadata_path, file_path], self.file_io.as_ref()).await
    }
}

impl<R: Ratchet, Fcm: Ratchet> FileIOBackend<R, Fcm> {
    async fn save_cnac_by_cid(&self, cid: u64) -> Result<(), AccountError> {
        let cnac = self
            .memory_backend
            .clients
            .read()
            .get(&cid)
            .cloned()
            .ok_or(AccountError::account_client_non_exists(cid))?;
        let outcome = self.save_cnac(&cnac).await;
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

    /// Writes the object `source` brings to `path`, telling `status` where it goes.
    async fn store_at(
        &self,
        path: &Path,
        at_path: AtPath,
        source: UnboundedReceiver<Vec<u8>>,
        metadata: &VirtualObjectMetadata,
        status: UnboundedSender<ObjectTransferStatus>,
    ) -> Result<Received, AccountError> {
        let shown = path.to_string_lossy();
        log::debug!(target: "citadel", "Will stream object to {shown}");
        let reception =
            Reception::begin(self.file_io.as_ref(), &shown, at_path, metadata.group_count).await?;
        let _ = status.send(ObjectTransferStatus::ReceptionBeginning(
            path.to_path_buf(),
            metadata.clone(),
        ));
        let received = reception.run(source).await?;
        log::info!(target: "citadel", "Successfully wrote {} bytes to {shown}", received.bytes);
        Ok(received)
    }

    /// Where `cid`'s received files are kept, or those under `kind`, made if need be, and the
    /// name the object `metadata` describes goes by there.
    async fn received_dir(
        &self,
        metadata: &VirtualObjectMetadata,
        kind: &str,
    ) -> Result<(PathBuf, String), AccountError> {
        let name = metadata.name.as_str();
        // `name` is sender-supplied. Reject anything that is not a relative path made solely of
        // normal components, so it cannot escape the per-CID transfer directory.
        // `PathBuf::push` with an absolute component (`/etc/...`, `C:\...`) replaces the base
        // entirely, and `..` segments traverse upward -- both are blocked here.
        validate_file_transfer_name(name)?;
        let transfers = &self.directory_store.as_ref().unwrap().file_transfer_dir;
        let dir = format!("{transfers}{kind}{}", metadata.cid);
        self.file_io.create_dir_all(&dir).await?;
        // Past the check above this is one file's name; what is left to it is how it shows.
        Ok((PathBuf::from(dir), sanitize_file_name(name, "file")))
    }

    /// Where the object at `path` of `cid`'s virtual filesystem is kept, its directory made.
    async fn virtual_path(&self, cid: u64, path: &Path) -> Result<PathBuf, AccountError> {
        let path = &crate::misc::prepare_virtual_path(path);
        crate::misc::validate_virtual_path(path)?;
        let root = &self.directory_store.as_ref().unwrap().virtual_dir;
        let stored = PathBuf::from(format!("{root}{cid}{}", path.display()));
        let mut dir = stored.clone();
        let _ = dir.pop();
        self.file_io.create_dir_all(&dir.to_string_lossy()).await?;
        Ok(stored)
    }

    /// Removes every file stored for the account: its encrypted virtual filesystem, and the files
    /// it received or fetched, finished or not.
    async fn remove_files_of(&self, cid: u64) -> Result<(), AccountError> {
        let dirs = self.directory_store.as_ref().unwrap();
        let pulled = format!("{}{PULLED_SUBDIR}/", dirs.file_transfer_dir);
        for dir in [&dirs.virtual_dir, &dirs.file_transfer_dir, &pulled] {
            self.remove_dir_of(cid, dir).await?;
        }
        Ok(())
    }

    /// Removes `cid`'s directory in `dir`, if it ever stored anything there.
    async fn remove_dir_of(&self, cid: u64, dir: &str) -> Result<(), AccountError> {
        if !self
            .file_io
            .exists(dir.trim_end_matches(['/', '\\']))
            .await?
        {
            return Ok(());
        }
        let name = cid.to_string();
        let owned = self.file_io.read_dir(dir).await?.into_iter().find(|entry| {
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

/// A stored RE-VFS object as a source to send: the file itself where this process can open paths,
/// and otherwise (a browser's OPFS or IndexedDB) its bytes as the store reads them.
#[cfg(not(target_family = "wasm"))]
async fn stored_object(
    path: PathBuf,
    _store: &Arc<dyn FileIO>,
) -> Result<Box<dyn ObjectSource>, AccountError> {
    Ok(Box::new(path))
}

#[cfg(target_family = "wasm")]
async fn stored_object(
    path: PathBuf,
    store: &Arc<dyn FileIO>,
) -> Result<Box<dyn ObjectSource>, AccountError> {
    use crate::backend::stored_object::StoredObject;
    let path = path.to_string_lossy().into_owned();
    Ok(Box::new(StoredObject::open(store.clone(), path).await?))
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
