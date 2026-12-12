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

/// What becomes of a file that has the object's path when the whole object is there.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum AtPath {
    /// The object takes its place.
    Replace,
    /// It stays, and the object is given up. The path was free when the object began to arrive.
    Keep,
}

/// A file opened at `path` of `store` for an object of `groups` groups.
pub(crate) struct Reception<'a> {
    store: &'a dyn FileIO,
    path: &'a str,
    at_path: AtPath,
    writer: Box<dyn AsyncStreamWriter>,
    groups: usize,
}

impl<'a> Reception<'a> {
    pub(crate) async fn begin(
        store: &'a dyn FileIO,
        path: &'a str,
        at_path: AtPath,
        groups: usize,
    ) -> Result<Self, AccountError> {
        Ok(Self {
            store,
            path,
            at_path,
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
        if self.at_path == AtPath::Keep && self.store.exists(self.path).await? {
            return Err(citadel_io::error!(
                citadel_io::ErrorCode::Io,
                format!("another file took the name {:?} meanwhile", self.path)
            ));
        }
        Ok(Received { bytes, group_len })
    }
}
