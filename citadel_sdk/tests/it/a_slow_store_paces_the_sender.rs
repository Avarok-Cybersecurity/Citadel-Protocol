#![cfg(not(target_family = "wasm"))]
//! A receiver whose store is slower than the network holds a bounded number of groups for it,
//! and the sender goes at the store's pace.
//!
//! The receiver once handed each reassembled group to an unbounded queue and acked it at once,
//! so the sender raced ahead and the queue grew by the difference in rates for as long as the
//! transfer ran. A group's completing ack now leaves only once the group is in the backend's
//! bounded queue, and every later ack waits behind it.
//!
//! What is measured is the sender's lead: each time its handle reports a group finished (the
//! group's completing ack arrived), how many groups it has finished against how many the store
//! has written. A finished group is at worst in the backend's queue (one group) or being written
//! (one more), so the lead is at most two whatever the rates. With acks sent at reassembly, the
//! lead runs to most of the file.

#[cfg(all(test, feature = "localhost-testing"))]
mod tests {
    use crate::host_sql_server::*;
    use crate::sqlite_host::SqliteHost;
    use async_trait::async_trait;
    use citadel_io::tokio;
    use citadel_sdk::prelude::*;
    use futures::StreamExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    /// Small groups, so the file is many of them: one RE-VFS chunk row each.
    const GROUP_BYTES: usize = 64 * 1024;
    /// How long the store takes per group: about 1.6 MB/s, far below loopback.
    const WRITE_TIME: Duration = Duration::from_millis(40);
    /// A finished group is in the backend's one-group queue or being written.
    const MOST_GROUPS_AHEAD_OF_THE_STORE: usize = 2;

    /// A host whose every chunk write takes `WRITE_TIME`, counting the groups it has written.
    struct SlowHost {
        inner: SqliteHost,
        written: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl SqlHost for SlowHost {
        async fn execute(&self, statements: Vec<SqlStatement>) -> Result<Vec<Vec<SqlRow>>, String> {
            let writes_a_chunk = statements
                .iter()
                .any(|s| s.sql.starts_with("INSERT INTO citadel_revfs_chunks"));
            if writes_a_chunk {
                tokio::time::sleep(WRITE_TIME).await;
            }
            let rows = self.inner.execute(statements).await;
            if writes_a_chunk {
                let _ = self.written.fetch_add(1, Ordering::SeqCst);
            }
            rows
        }

        fn storage_quota(&self) -> Result<StorageQuota, String> {
            self.inner.storage_quota()
        }
    }

    /// Each group the sender finished: (groups finished, groups the store had written, when).
    type Progress = Vec<(usize, usize, Duration)>;

    async fn send_and_watch(
        conn: CitadelClientServerConnection<StackedRatchet>,
        written: Arc<AtomicUsize>,
    ) -> Result<Progress, NetworkError> {
        let remote = &conn.remote;
        let transfer_type = TransferType::RemoteEncryptedVirtualFilesystem {
            virtual_path: prepare_virtual_path(PathBuf::from(VIRTUAL_PATH)),
            security_level: SecurityLevel::Standard,
        };
        let mut subscription = remote
            .remote()
            .send_callback_subscription(NodeRequest::SendObject(SendObject {
                source: Box::new(PathBuf::from(SOURCE)),
                chunk_size: Some(GROUP_BYTES),
                session_cid: remote.user().get_session_cid(),
                v_conn_type: *remote.user(),
                transfer_type,
            }))
            .await?;
        let mut handle = loop {
            match subscription.next().await.map(|e| e.into_result()) {
                Some(Ok(NodeResult::ObjectTransferHandle(ObjectTransferHandle {
                    handle, ..
                }))) => break handle,
                Some(Ok(other)) => log::warn!(target: "citadel", "ignoring {other:?}"),
                other => panic!("the subscription ended before a handle: {other:?}"),
            }
        };
        let started = Instant::now();
        let mut progress = Progress::new();
        while let Some(status) = handle.next().await {
            match status {
                ObjectTransferStatus::TransferTick(group, ..) => {
                    progress.push((group + 1, written.load(Ordering::SeqCst), started.elapsed()))
                }
                ObjectTransferStatus::TransferComplete => return Ok(progress),
                ObjectTransferStatus::Fail(why) => panic!("the transfer failed: {why}"),
                _ => {}
            }
        }
        panic!("the sender's handle ended without a verdict")
    }

    #[citadel_io::tokio::test(flavor = "multi_thread")]
    async fn a_sender_runs_no_further_ahead_of_a_slow_store_than_its_queue() {
        let written = Arc::new(AtomicUsize::new(0));
        let host = HostSqlHandle::new(SlowHost {
            inner: SqliteHost::in_memory(StorageQuota::Unlimited),
            written: written.clone(),
        });
        let watched = written.clone();
        let progress = against_server(host, move |conn| send_and_watch(conn, watched)).await;
        let progress = progress.expect("the upload failed");

        let groups = std::fs::metadata(SOURCE).unwrap().len() as usize / GROUP_BYTES;
        assert!(
            progress.len() + 1 >= groups,
            "{} of about {groups} groups reported",
            progress.len()
        );
        let lead =
            |(finished, stored, _): &(usize, usize, Duration)| finished - stored.min(finished);
        let worst = progress.iter().map(lead).max().unwrap();
        log::info!(target: "citadel", "sender's lead over the store, per group: {progress:?}");
        assert!(
            worst <= MOST_GROUPS_AHEAD_OF_THE_STORE,
            "the sender finished {worst} groups the store had not written: {progress:?}"
        );
        // The pace: no group finishes before the store could have written all but the last two.
        for (finished, _, at) in &progress {
            let floor = WRITE_TIME * finished.saturating_sub(MOST_GROUPS_AHEAD_OF_THE_STORE) as u32;
            assert!(
                *at >= floor,
                "group {finished} finished at {at:?}, before {floor:?}"
            );
        }
    }
}
