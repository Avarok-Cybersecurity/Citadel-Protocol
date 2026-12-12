//! A node that keeps other people's RE-VFS objects in a directory, and the owner of some of them.
//! Each visit starts both nodes afresh over the same directories, as after a restart.

use crate::common::server_restart::{rebind, stop, RemoteSlot};
use crate::common::{NodeState, ReconnectionTestKernel};
use crate::host_sql_server::StorageServerKernel;
use citadel_io::tokio;
use citadel_sdk::prelude::*;
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use uuid::Uuid;

const PASSWORD: &str = "password123";
const USERNAME: &str = "owner";
/// Sixteen megabytes there and back, in an unoptimized build on a busy machine.
const VISIT_MUST_END_WITHIN: Duration = Duration::from_secs(120);

pub struct DiskHolder {
    /// Both nodes' stores, removed with this value.
    dir: PathBuf,
    /// Where the owner knows the holder, so every visit's holder listens there.
    addr: SocketAddr,
    /// The root of the owner's current RE-VFS key, read for every transfer.
    root: Arc<Mutex<[u8; 32]>>,
}

impl DiskHolder {
    pub fn new() -> Self {
        citadel_logging::setup_log();
        Self {
            dir: std::env::temp_dir().join(format!("disk-holder-{}", Uuid::new_v4())),
            addr: free_addr(),
            root: Arc::new(Mutex::new([1; 32])),
        }
    }

    /// Replaces the owner's key, as a new recovery phrase does.
    pub fn use_key(root: &Mutex<[u8; 32]>, seed: u8) {
        *root.lock().unwrap() = [seed; 32];
    }

    pub fn root(&self) -> Arc<Mutex<[u8; 32]>> {
        self.root.clone()
    }

    /// The owner's files, as the owner's application reaches them.
    pub fn owner_store(&self) -> citadel_user::backend::file_store::FileStore {
        self.store("owner").file_store().unwrap()
    }

    /// Where the holder keeps the files sent to it, in a directory for each account.
    pub fn received_dir(&self) -> PathBuf {
        self.dir.join("holder").join("transfers")
    }

    fn store(&self, node: &str) -> BackendType {
        BackendType::Filesystem(self.dir.join(node).to_string_lossy().to_string())
    }

    /// Starts the holder and the owner, and returns what `body` made of their connection. The
    /// owner registers on the visit that finds no account of theirs.
    pub async fn visit<F, Fut, T>(&self, body: F) -> T
    where
        F: FnOnce(CitadelClientServerConnection<StackedRatchet>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = T> + Send,
        T: Send + 'static,
    {
        let holder_remote = RemoteSlot::default();
        let holder = self.holder(holder_remote.clone());
        let is_new = !self.dir.join("owner").exists();
        let addr = self.addr;
        let (tx, mut rx) = tokio::sync::oneshot::channel();
        let kernel = ReconnectionTestKernel::new(
            Arc::new(NodeState::default()),
            move |remote: NodeRemote<StackedRatchet>, _| async move {
                let accept = CertVerification::SelfSignedAccepted;
                if is_new {
                    let _ = remote
                        .register_with_defaults(addr, USERNAME, USERNAME, PASSWORD, accept)
                        .await?;
                }
                let auth = AuthenticationRequest::credentialed(USERNAME, PASSWORD);
                let conn = remote.connect_with_defaults(auth, accept).await?;
                let _ = tx.send(body(conn).await);
                remote.shutdown().await
            },
        );
        let root = self.root();
        let owner = citadel_sdk::test_common::node_builder()
            .with_link_manager(LinkManagerMode::Legacy)
            .with_stun_servers(citadel_sdk::test_common::LOCALHOST_STUN_SERVERS)
            .with_direct_path(DirectPathPolicy::CONSERVATIVE)
            .with_max_security_level(citadel_sdk::test_common::localhost_max_security_level())
            .with_backend(self.store("owner"))
            .with_revfs_key_source(move |cid: u64| {
                RevfsKey::derive(&root.lock().unwrap(), "localhost", cid).ok()
            })
            .build(kernel)
            .unwrap();
        citadel_io::time::runnable_timeout(VISIT_MUST_END_WITHIN, async move {
            tokio::pin!(holder);
            tokio::select! {
                res = &mut holder => panic!("the holder ended first: {:?}", res.map(|_| ())),
                res = owner => drop(res.expect("the owner's node failed")),
            }
            // The next visit's holder listens where this one does.
            stop(&holder_remote, holder)
                .await
                .expect("the holder did not stop cleanly");
            rx.try_recv().expect("the owner's node reported nothing")
        })
        .await
        .expect("the visit never ended")
    }

    fn holder(&self, remote: RemoteSlot) -> NodeFuture<'static, StorageServerKernel> {
        let listener = NativeOrderedReliableConfig::from_tokio_listener(rebind(self.addr)).unwrap();
        let (node, _) =
            citadel_sdk::test_common::server_test_node(StorageServerKernel(remote), |builder| {
                let _ = builder
                    .with_node_type(NodeType::Server(self.addr))
                    .with_underlying_protocol(ServerMode::OrderedReliable(listener))
                    .with_backend(self.store("holder"));
            });
        node
    }
}

impl Drop for DiskHolder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A loopback address free when asked for.
fn free_addr() -> SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}
