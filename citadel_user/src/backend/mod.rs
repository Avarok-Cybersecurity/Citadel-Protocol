//! Backend Storage and Persistence Layer
//!
//! This module provides the persistence and storage infrastructure for the Citadel Protocol,
//! supporting multiple backend types including filesystem, in-memory, Redis, and SQL databases.
//!
//! # Features
//!
//! * **Multiple Backend Support**
//!   - In-memory storage for ephemeral data
//!   - Filesystem persistence
//!   - Redis database integration
//!   - SQL database support (PostgreSQL, MySQL, SQLite)
//!
//! * **Common Interface**
//!   - Unified backend connection trait
//!   - Consistent error handling
//!   - Async operation support
//!   - Transaction management
//!
//! * **Data Management**
//!   - Account persistence
//!   - Virtual filesystem operations
//!   - Peer relationship storage
//!   - Object transfer handling
//!
//! # Important Notes
//!
//! * Backend selection is feature-gated at compile time
//! * In-memory backend does not persist between restarts
//! * Database connections are managed automatically
//! * All operations are thread-safe
//! * Backends implement automatic reconnection
//!
//! # Related Components
//!
//! * `AccountManager` - Primary user of backend services
//! * `ClientNetworkAccount` - Stored account data
//! * `VirtualObjectMetadata` - File transfer metadata
//! * `PersistenceHandler` - Backend connection management

use std::collections::HashMap;
use std::ops::Deref;
use std::sync::Arc;

use async_trait::async_trait;

use citadel_crypt::ratchets::mono::MonoRatchet;
use citadel_crypt::ratchets::stacked::StackedRatchet;
use citadel_crypt::ratchets::Ratchet;

#[cfg(all(feature = "redis", not(coverage)))]
use crate::backend::redis_backend::RedisConnectionOptions;
#[cfg(all(feature = "sql", not(coverage)))]
use crate::backend::sql_backend::SqlConnectionOptions;
use crate::client_account::ClientNetworkAccount;
use crate::misc::{AccountError, CNACMetadata};
use citadel_crypt::scramble::streaming_crypt_scrambler::ObjectSource;
use citadel_io::tokio::sync::mpsc::UnboundedSender;
use citadel_types::proto::{ObjectTransferStatus, VirtualObjectMetadata};
use citadel_types::user;
use citadel_types::user::MutualPeer;

/// One write of an account's file at a time (for `file_io_backend`, so under its cfg)
#[cfg(any(
    feature = "filesystem",
    all(feature = "browser-storage", target_family = "wasm")
))]
mod account_write_order;
/// The browser's stores: OPFS, and IndexedDB where OPFS is not writable
#[cfg(any(test, all(feature = "browser-storage", target_family = "wasm")))]
pub mod browser;
/// Async file I/O abstraction trait
pub mod file_io;
/// File I/O backend implementation (supports filesystem and OPFS)
#[cfg(any(
    feature = "filesystem",
    all(feature = "browser-storage", target_family = "wasm")
))]
pub mod file_io_backend;
/// Where a backend keeps its files
pub mod file_store;
/// The objects a backend holds for other nodes
#[cfg(any(
    feature = "filesystem",
    all(feature = "browser-storage", target_family = "wasm")
))]
pub mod held_objects;
/// A backend over SQL storage the host provides (e.g. a Durable Object's SQLite)
pub mod host_sql;
/// Accounts as records in a store of their own, written a record at a time
pub mod kv;
/// Implementation for an in-memory backend. No synchronization occurs.
/// This is useful for no-fs environments
pub mod memory;
/// The names received files are kept under (for `file_io_backend`, so under its cfg)
#[cfg(any(
    feature = "filesystem",
    all(feature = "browser-storage", target_family = "wasm")
))]
mod received_names;
/// An object being received, written whole or not at all (for `file_io_backend`, so under its cfg)
#[cfg(any(
    feature = "filesystem",
    all(feature = "browser-storage", target_family = "wasm")
))]
mod received_object;
#[cfg(all(feature = "redis", not(coverage)))]
/// Implementation for the redis backend
pub mod redis_backend;
#[cfg(all(feature = "sql", not(coverage)))]
/// Implementation for the SQL backend
pub mod sql_backend;
/// Standard filesystem I/O implementation
#[cfg(all(feature = "filesystem", not(target_family = "wasm")))]
pub mod std_file_io;
/// The groups a stored object is sent back in (for `file_io_backend`, so under its cfg)
#[cfg(any(
    feature = "filesystem",
    all(feature = "browser-storage", target_family = "wasm")
))]
mod stored_groups;
/// A stored file as the source of a transfer
pub mod stored_object;
/// Utils for the backend trait
#[allow(missing_docs)]
pub mod utils;

/// The groups of an object being received, in order, on their way to a backend. Bounded: whoever
/// feeds it waits while the backend is behind, so a fast network cannot queue faster than the
/// store writes. Its capacity is the feeder's to choose; a backend only drains it.
pub type ObjectGroups = citadel_io::tokio::sync::mpsc::Receiver<Vec<u8>>;

/// Used when constructing the account manager
#[derive(Clone, Debug, Eq, PartialEq)]
#[allow(variant_size_differences)]
pub enum BackendType {
    /// No true synchronization will occur; data is lost between program
    /// executions. Ideal for WASM environments that don't have filesystem
    /// access
    InMemory,
    /// Synchronization will occur on the filesystem
    #[cfg(all(feature = "filesystem", not(target_family = "wasm")))]
    Filesystem(String),
    /// Synchronization will occur via OPFS (Origin Private File System), under this directory
    #[cfg(all(feature = "browser-storage", target_family = "wasm"))]
    Opfs(String),
    /// Synchronization will occur via IndexedDB, in the database of this name: for a browser
    /// whose Origin Private File System is not writable
    #[cfg(all(feature = "browser-storage", target_family = "wasm"))]
    IndexedDb(String),
    #[cfg(all(feature = "sql", not(coverage)))]
    /// Synchronization will occur on a remote SQL database
    SQLDatabase(String, SqlConnectionOptions),
    #[cfg(all(feature = "redis", not(coverage)))]
    /// Synchronization will occur on a remote redis database
    Redis(String, RedisConnectionOptions),
    /// Synchronization will occur through SQL storage the host process provides
    HostSql(host_sql::HostSqlHandle),
}

impl BackendType {
    /// Platform-aware default backend selection.
    ///
    /// On native + filesystem feature: uses `~/.citadel/<uuid>` directory, and fails when there is
    /// no home directory (a service account without one) rather than guessing another place.
    /// On WASM or without filesystem feature: uses in-memory storage.
    ///
    /// Under `localhost-testing` the same kind of store goes under the OS temp
    /// dir instead. The directory is a fresh uuid on every call, so no later run
    /// ever reads it back: every test node built without a backend left one
    /// behind in the user's home, forever -- 27,000 of them, 6 GB, on one
    /// developer machine. `localhost-testing` is only ever enabled by
    /// dev-dependencies, so release builds keep `~/.citadel`.
    pub fn platform_default() -> Result<Self, AccountError> {
        #[cfg(all(feature = "filesystem", not(target_family = "wasm")))]
        {
            #[cfg(feature = "localhost-testing")]
            let base = Some(std::env::temp_dir());
            #[cfg(not(feature = "localhost-testing"))]
            let base = dirs2::home_dir();
            return store_under(base).map(BackendType::Filesystem);
        }

        #[allow(unreachable_code)]
        Ok(BackendType::InMemory)
    }
}

/// A fresh store directory under `base`, which must exist and be UTF-8.
#[cfg(all(feature = "filesystem", not(target_family = "wasm")))]
fn store_under(base: Option<std::path::PathBuf>) -> Result<String, AccountError> {
    let unavailable = || citadel_io::error!(citadel_io::ErrorCode::BackendHomeDirUnavailable);
    let mut base = base.ok_or_else(unavailable)?;
    base.push(format!(".citadel/{}", uuid::Uuid::new_v4().as_u128()));
    base.to_str().map(str::to_string).ok_or_else(unavailable)
}

impl BackendType {
    /// Returns `true` if this backend uses the local filesystem for storage.
    pub fn is_filesystem_backend(&self) -> bool {
        #[cfg(all(feature = "filesystem", not(target_family = "wasm")))]
        {
            matches!(self, BackendType::Filesystem(..))
        }
        #[cfg(not(all(feature = "filesystem", not(target_family = "wasm"))))]
        {
            false
        }
    }

    /// Whether this backend stores the objects streamed to it (file transfers, RE-VFS). Nodes
    /// exchange it when they connect, and a node refuses to send a file to one that cannot.
    pub fn stores_streamed_objects(&self) -> bool {
        self.file_store().is_some() || matches!(self, BackendType::HostSql(_))
    }

    /// Creates a new [`BackendType`] given the provided `url`. Returns an error
    /// if the URL could not be parsed
    pub fn new<T: Into<String>>(url: T) -> Result<Self, AccountError> {
        let addr = url.into();
        #[cfg(all(feature = "redis", not(coverage)))]
        {
            if addr.starts_with("redis") {
                return Ok(BackendType::redis(addr));
            }
        }

        #[cfg(all(feature = "sql", not(coverage)))]
        {
            if addr.starts_with("mysql")
                || addr.starts_with("postgres")
                || addr.starts_with("sqlite")
            {
                return Ok(BackendType::sql(addr));
            }
        }

        #[cfg(all(feature = "filesystem", not(target_family = "wasm")))]
        {
            if addr.starts_with("file:") {
                return Ok(Self::filesystem(addr));
            }
        }

        #[cfg(all(feature = "browser-storage", target_family = "wasm"))]
        {
            if addr.starts_with("opfs://") {
                return Ok(Self::opfs(addr));
            }
            if addr.starts_with("indexeddb://") {
                return Ok(Self::indexed_db(addr));
            }
        }

        Err(citadel_io::error!(
            citadel_io::ErrorCode::BackendTargetInvalid,
            addr.to_string()
        ))
    }

    #[cfg(all(feature = "filesystem", not(target_family = "wasm")))]
    /// For requesting the use of the local filesystem as a backend
    /// URL format: file:/path/to/directory (unix) or file:C\windows\dir (windows)
    pub fn filesystem<T: Into<String>>(path: T) -> Self {
        Self::Filesystem(path.into().replace("file:", ""))
    }

    #[cfg(all(feature = "browser-storage", target_family = "wasm"))]
    /// For requesting the use of OPFS (Origin Private File System) as a backend.
    /// URL format: opfs://path/to/directory
    pub fn opfs<T: Into<String>>(path: T) -> Self {
        Self::Opfs(path.into().replace("opfs://", ""))
    }

    #[cfg(all(feature = "browser-storage", target_family = "wasm"))]
    /// For requesting the use of IndexedDB as a backend, where OPFS is not writable.
    /// URL format: indexeddb://database-name
    pub fn indexed_db<T: Into<String>>(name: T) -> Self {
        Self::IndexedDb(name.into().replace("indexeddb://", ""))
    }

    #[cfg(all(feature = "redis", not(coverage)))]
    /// For requesting the use of the redis backend driver.
    /// URL format: redis://[<username>][:<password>@]<hostname>[:port][/<db>]
    /// If unix socket support is available:
    /// URL format: redis+unix:///<path>[?db=<db>[&pass=<password>][&user=<username>]]
    pub fn redis<T: Into<String>>(url: T) -> BackendType {
        Self::redis_with(url, Default::default())
    }

    #[cfg(all(feature = "redis", not(coverage)))]
    /// Like [`Self::redis`], but with custom options
    pub fn redis_with<T: Into<String>>(url: T, opts: RedisConnectionOptions) -> BackendType {
        BackendType::Redis(url.into(), opts)
    }

    /// For requesting the use of the SqlBackend driver. Url should be in the form:
    /// "mysql://username:password@ip/database"
    /// "postgres:// [...]"
    /// "sqlite:/path/to/file.db"
    ///
    /// PostgreSQL, MySQL, SqLite supported
    #[cfg(all(feature = "sql", not(coverage)))]
    pub fn sql<T: Into<String>>(url: T) -> BackendType {
        BackendType::SQLDatabase(url.into(), Default::default())
    }

    /// Like [`Self::sql`], but with custom options
    #[cfg(all(feature = "sql", not(coverage)))]
    pub fn sql_with<T: Into<String>>(url: T, opts: SqlConnectionOptions) -> BackendType {
        BackendType::SQLDatabase(url.into(), opts)
    }
}

/// Why a backend refuses to hand an account to another agent: only the file-backed ones
/// (filesystem, OPFS, IndexedDB) and memory keep a record that can move whole.
pub const HANDOVER_UNSUPPORTED: &str = "this account backend cannot hand accounts over";

/// An interface for synchronizing information do differing target
#[async_trait]
pub trait BackendConnection<R: Ratchet, Fcm: Ratchet>: Send + Sync {
    /// This should be run for handling any types of underlying connect operations
    async fn connect(&mut self) -> Result<(), AccountError>;
    /// Determines if connected or not
    async fn is_connected(&self) -> Result<bool, AccountError>;
    /// Saves the entire cnac to the DB
    async fn save_cnac(&self, cnac: &ClientNetworkAccount<R, Fcm>) -> Result<(), AccountError>;
    /// Find a CNAC by cid
    async fn get_cnac_by_cid(
        &self,
        cid: u64,
    ) -> Result<Option<ClientNetworkAccount<R, Fcm>>, AccountError>;
    /// Gets the client by username
    async fn get_client_by_username(
        &self,
        username: &str,
    ) -> Result<Option<ClientNetworkAccount<R, Fcm>>, AccountError> {
        self.get_cnac_by_cid(user::username_to_cid(username)).await
    }
    /// Determines if a CID is registered
    async fn cid_is_registered(&self, cid: u64) -> Result<bool, AccountError>;
    /// Removes a CNAC by cid
    async fn delete_cnac_by_cid(&self, cid: u64) -> Result<(), AccountError>;
    /// Removes all CNACs
    async fn purge(&self) -> Result<usize, AccountError>;
    /// The account's record exactly as this backend stores it, `None` when it holds no such
    /// account: what one agent on a device hands another (citadel-internal-service
    /// docs/AGENT-HANDOVER.md). Refused by a backend that cannot hand accounts over.
    async fn stored_account_record(&self, _cid: u64) -> Result<Option<Vec<u8>>, AccountError> {
        Err(AccountError::msg(HANDOVER_UNSUPPORTED))
    }
    /// Keeps `record`, as `stored_account_record` gave it, as this backend's account, replacing
    /// any with its CID, and returns that CID.
    async fn adopt_account_record(&self, _record: Vec<u8>) -> Result<u64, AccountError> {
        Err(AccountError::msg(HANDOVER_UNSUPPORTED))
    }
    /// Determines if a username exists
    async fn username_exists(&self, username: &str) -> Result<bool, AccountError> {
        self.cid_is_registered(user::username_to_cid(username))
            .await
    }
    /// Returns a list of impersonal cids
    async fn get_registered_impersonal_cids(
        &self,
        limit: Option<i32>,
    ) -> Result<Option<Vec<u64>>, AccountError>;
    /// Gets the username by CID
    async fn get_username_by_cid(&self, cid: u64) -> Result<Option<String>, AccountError>;
    /// Gets the full name by CID
    async fn get_full_name_by_cid(&self, cid: u64) -> Result<Option<String>, AccountError>;
    /// Gets the CID by username
    fn get_cid_by_username(&self, username: &str) -> u64 {
        user::username_to_cid(username)
    }
    /// Registers two peers together
    async fn register_p2p_as_server(&self, cid0: u64, cid1: u64) -> Result<(), AccountError>;
    /// registers p2p as client
    async fn register_p2p_as_client(
        &self,
        session_cid: u64,
        peer_cid: u64,
        peer_username: String,
    ) -> Result<(), AccountError>;
    /// Deregisters two peers from each other
    async fn deregister_p2p_as_server(&self, cid0: u64, cid1: u64) -> Result<(), AccountError>;
    /// Deregisters two peers from each other
    async fn deregister_p2p_as_client(
        &self,
        session_cid: u64,
        peer_cid: u64,
    ) -> Result<Option<MutualPeer>, AccountError>;
    /// Returns a list of hyperlan peers for the client
    async fn get_hyperlan_peer_list(
        &self,
        session_cid: u64,
    ) -> Result<Option<Vec<u64>>, AccountError>;
    /// Returns the metadata for a client
    async fn get_client_metadata(
        &self,
        session_cid: u64,
    ) -> Result<Option<CNACMetadata>, AccountError>;
    /// Gets all the metadata for many clients
    async fn get_clients_metadata(
        &self,
        limit: Option<i32>,
    ) -> Result<Vec<CNACMetadata>, AccountError>;
    /// Gets hyperlan peer
    async fn get_hyperlan_peer_by_cid(
        &self,
        session_cid: u64,
        peer_cid: u64,
    ) -> Result<Option<MutualPeer>, AccountError>;
    /// Determines if the peer exists or not
    async fn hyperlan_peer_exists(
        &self,
        session_cid: u64,
        peer_cid: u64,
    ) -> Result<bool, AccountError>;
    /// Determines if the input cids are mutual to the implicated cid in order
    async fn hyperlan_peers_are_mutuals(
        &self,
        session_cid: u64,
        peers: &[u64],
    ) -> Result<Vec<bool>, AccountError>;
    /// Returns a set of PeerMutual containers
    async fn get_hyperlan_peers(
        &self,
        session_cid: u64,
        peers: &[u64],
    ) -> Result<Vec<MutualPeer>, AccountError>;
    /// Gets hyperland peer by username
    async fn get_hyperlan_peer_by_username(
        &self,
        session_cid: u64,
        username: &str,
    ) -> Result<Option<MutualPeer>, AccountError> {
        self.get_hyperlan_peer_by_cid(session_cid, user::username_to_cid(username))
            .await
    }
    /// Gets all peers for client
    async fn get_hyperlan_peer_list_as_server(
        &self,
        session_cid: u64,
    ) -> Result<Option<Vec<MutualPeer>>, AccountError>;
    /// Synchronizes the list locally. Returns true if needs to be saved
    async fn synchronize_hyperlan_peer_list_as_client(
        &self,
        cnac: &ClientNetworkAccount<R, Fcm>,
        peers: Vec<MutualPeer>,
    ) -> Result<(), AccountError>;
    /// Returns a vector of bytes from the byte map
    async fn get_byte_map_value(
        &self,
        session_cid: u64,
        peer_cid: u64,
        key: &str,
        sub_key: &str,
    ) -> Result<Option<Vec<u8>>, AccountError>;
    /// Removes a value from the byte map, returning the previous value
    async fn remove_byte_map_value(
        &self,
        session_cid: u64,
        peer_cid: u64,
        key: &str,
        sub_key: &str,
    ) -> Result<Option<Vec<u8>>, AccountError>;
    /// Stores a value in the byte map, either creating or overwriting any pre-existing value
    async fn store_byte_map_value(
        &self,
        session_cid: u64,
        peer_cid: u64,
        key: &str,
        sub_key: &str,
        value: Vec<u8>,
    ) -> Result<Option<Vec<u8>>, AccountError>;
    /// Obtains a list of K,V pairs such that they reside inside `key`
    async fn get_byte_map_values_by_key(
        &self,
        session_cid: u64,
        peer_cid: u64,
        key: &str,
    ) -> Result<HashMap<String, Vec<u8>>, AccountError>;
    /// Obtains a list of K,V pairs such that `needle` is a subset of the K value
    async fn remove_byte_map_values_by_key(
        &self,
        session_cid: u64,
        peer_cid: u64,
        key: &str,
    ) -> Result<HashMap<String, Vec<u8>>, AccountError>;
    /// Makes every one of `changes` under `key`, in order: a value is stored, `None` removes.
    /// A node whose accounts are files (a filesystem, OPFS, IndexedDB) or only in memory makes
    /// them together, in one write: none or all are there after a crash. The others make them one
    /// by one, so a caller orders them as it would its own writes.
    async fn change_byte_map_values(
        &self,
        session_cid: u64,
        peer_cid: u64,
        key: &str,
        changes: Vec<(String, Option<Vec<u8>>)>,
    ) -> Result<(), AccountError> {
        for (sub_key, value) in changes {
            let _previous = match value {
                Some(value) => {
                    self.store_byte_map_value(session_cid, peer_cid, key, &sub_key, value)
                        .await?
                }
                None => {
                    self.remove_byte_map_value(session_cid, peer_cid, key, &sub_key)
                        .await?
                }
            };
        }
        Ok(())
    }
    /// Streams an object to the backend
    async fn stream_object_to_backend(
        &self,
        source: ObjectGroups,
        sink_metadata: &VirtualObjectMetadata,
        status_tx: UnboundedSender<ObjectTransferStatus>,
    ) -> Result<(), AccountError>;
    /// Streams to the backend an object this node asked its holder for. It is a copy of what the
    /// holder keeps, so it takes the place of the last copy, and not of a file sent to this node.
    async fn stream_pulled_object_to_backend(
        &self,
        source: ObjectGroups,
        sink_metadata: &VirtualObjectMetadata,
        status_tx: UnboundedSender<ObjectTransferStatus>,
    ) -> Result<(), AccountError> {
        self.stream_object_to_backend(source, sink_metadata, status_tx)
            .await
    }
    /// Returns the encrypted file from the virtual filesystem into the provided buffer.
    /// The security level used to encrypt the data is also returned
    #[allow(unused_variables)]
    async fn revfs_get_file_info(
        &self,
        cid: u64,
        virtual_path: std::path::PathBuf,
    ) -> Result<(Box<dyn ObjectSource>, VirtualObjectMetadata), AccountError> {
        Err(citadel_io::error!(citadel_io::ErrorCode::RevfsUnsupported))
    }
    /// Deletes the encrypted file from the virtual filesystem
    #[allow(unused_variables)]
    async fn revfs_delete(
        &self,
        cid: u64,
        virtual_path: std::path::PathBuf,
    ) -> Result<(), AccountError> {
        Err(citadel_io::error!(citadel_io::ErrorCode::RevfsUnsupported))
    }
}

/// This is what every C/NAC gets. This gets called before making I/O operations
pub struct PersistenceHandler<R: Ratchet = StackedRatchet, Fcm: Ratchet = MonoRatchet> {
    inner: Arc<dyn BackendConnection<R, Fcm>>,
}

impl<R: Ratchet, Fcm: Ratchet> PersistenceHandler<R, Fcm> {
    /// Creates a new persistence handler, connecting to the backend then
    /// returning self
    pub async fn create<T: BackendConnection<R, Fcm> + 'static>(
        mut inner: T,
    ) -> Result<Self, AccountError> {
        inner.connect().await?;
        Ok(Self {
            inner: Arc::new(inner),
        })
    }
}

impl<R: Ratchet, Fcm: Ratchet> Deref for PersistenceHandler<R, Fcm> {
    type Target = Arc<dyn BackendConnection<R, Fcm>>;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl<R: Ratchet, Fcm: Ratchet> Clone for PersistenceHandler<R, Fcm> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

#[cfg(all(test, feature = "filesystem", not(target_family = "wasm")))]
mod default_backend_tests {
    use super::{store_under, BackendType};
    use citadel_io::ErrorCode;

    #[test]
    fn no_home_directory_is_an_error_not_a_panic() {
        let refused = store_under(None).map_err(|err| err.code);
        assert_eq!(refused, Err(ErrorCode::BackendHomeDirUnavailable));
    }

    #[cfg(unix)]
    #[test]
    fn a_home_directory_that_is_not_utf8_is_an_error_not_a_panic() {
        use std::os::unix::ffi::OsStrExt;
        let home = std::path::PathBuf::from(std::ffi::OsStr::from_bytes(b"/home/\xff"));
        let refused = store_under(Some(home)).map_err(|err| err.code);
        assert_eq!(refused, Err(ErrorCode::BackendHomeDirUnavailable));
    }

    fn default_dir() -> std::path::PathBuf {
        match BackendType::platform_default().unwrap() {
            BackendType::Filesystem(dir) => std::path::PathBuf::from(dir),
            other => panic!("the default backend is not a filesystem store: {other:?}"),
        }
    }

    #[cfg(feature = "localhost-testing")]
    #[test]
    fn a_test_build_keeps_default_stores_out_of_the_home_directory() {
        let dir = default_dir();
        assert!(
            dir.starts_with(std::env::temp_dir()),
            "a test node's default store went to {dir:?}, not the temp dir"
        );
    }

    #[cfg(not(feature = "localhost-testing"))]
    #[test]
    fn a_release_build_keeps_its_default_store_in_the_home_directory() {
        let dir = default_dir();
        assert!(
            dir.starts_with(dirs2::home_dir().unwrap().join(".citadel")),
            "the default store moved: {dir:?}"
        );
    }
}
