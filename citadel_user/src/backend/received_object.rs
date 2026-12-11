//! An object being received, written to a store: the whole of it, or nothing.

use crate::backend::file_io::{AsyncStreamWriter, FileIO};
use crate::misc::AccountError;
use citadel_io::tokio::sync::mpsc::UnboundedReceiver;

/// What was written.
pub(crate) struct Received {
    pub(crate) bytes: u64,
    /// The length of the first group, which every group but the last shares.
    pub(crate) group_len: usize,
}

/// A file opened at `path` of `store` for an object of `groups` groups.
pub(crate) struct Reception {
    writer: Box<dyn AsyncStreamWriter>,
    groups: usize,
}

impl Reception {
    pub(crate) async fn begin(
        store: &dyn FileIO,
        path: &str,
        groups: usize,
    ) -> Result<Self, AccountError> {
        Ok(Self {
            writer: store.create_streaming_writer(path).await?,
            // An empty object still travels as one empty group.
            groups: groups.max(1),
        })
    }

    /// Writes each group as it comes, and keeps the file only if every group did. A stream that
    /// closes early (the sender vanished, a group did not open) or a store that refuses a write
    /// (it is full) leaves what was at the path before.
    pub(crate) async fn run(
        mut self,
        mut source: UnboundedReceiver<Vec<u8>>,
    ) -> Result<Received, AccountError> {
        match self.take_all(&mut source).await {
            Ok(received) => self.writer.finish().await.map(|()| received),
            Err(err) => {
                if let Err(left) = self.writer.abort().await {
                    log::warn!(target: "citadel", "An unfinished file was not removed: {left}");
                }
                Err(err)
            }
        }
    }

    async fn take_all(
        &mut self,
        source: &mut UnboundedReceiver<Vec<u8>>,
    ) -> Result<Received, AccountError> {
        let (mut bytes, mut group_len) = (0, 0);
        for arrived in 0..self.groups {
            let Some(group) = source.recv().await else {
                return Err(citadel_io::error!(
                    citadel_io::ErrorCode::FileTransferIncomplete,
                    arrived,
                    self.groups
                ));
            };
            if arrived == 0 {
                group_len = group.len();
            }
            bytes += group.len() as u64;
            self.writer.write_chunk(&group).await?;
        }
        Ok(Received { bytes, group_len })
    }
}
