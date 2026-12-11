//! The RE-VFS objects a node holds for others, as files of its store: what an application needs
//! to move them to another store of the same device. Each stays sealed under its owner's keys.
//! They come in through `BackendConnection::stream_object_to_backend`, as any object does.

use super::file_store::FileStore;
use super::stored_groups::{from_record, to_record};
use crate::directory_store::setup_directory;
use crate::misc::{
    prepare_virtual_path, validate_virtual_path, AccountError, PLATFORM_SEPARATOR,
    VIRTUAL_FILE_METADATA_EXT,
};
use citadel_types::proto::VirtualObjectMetadata;

/// An object held for another node.
#[derive(Debug, Clone)]
pub struct HeldObject {
    /// The node whose object it is.
    pub owner: u64,
    /// Its path in that node's virtual filesystem, with `/` between its parts.
    pub path: String,
    /// How many bytes of it are stored.
    pub len: u64,
    /// When it was stored, in milliseconds since the Unix epoch, where the store keeps that.
    pub stored_ms: Option<u64>,
    /// What its owner said of it.
    pub metadata: VirtualObjectMetadata,
    /// The length of its sealed groups: it opens only if it is given back in these. `None` for
    /// one stored before this was recorded, if its owner chose a length of its own.
    pub group_len: Option<usize>,
}

impl HeldObject {
    /// What its holder keeps beside it, as bytes; `None` if the length of its groups is unknown.
    pub fn record(&self) -> Result<Option<Vec<u8>>, AccountError> {
        self.group_len
            .map(|group_len| to_record(&self.metadata, group_len))
            .transpose()
    }

    /// The metadata and the length of the groups that `record` holds.
    pub fn read_record(
        record: Vec<u8>,
    ) -> Result<(VirtualObjectMetadata, Option<usize>), AccountError> {
        from_record(record)
    }
}

impl FileStore {
    /// Every object held here. One whose record cannot be read is left out: it cannot be given
    /// back either.
    pub async fn held_objects(&self) -> Result<Vec<HeldObject>, AccountError> {
        let root = setup_directory(self.home.clone())?.virtual_dir;
        let mut held = Vec::new();
        for owner in self
            .entries(root.trim_end_matches(PLATFORM_SEPARATOR))
            .await?
        {
            let Ok(cid) = last_part(&owner.path).parse() else {
                continue;
            };
            let mut dirs = vec![(owner.path, String::new())];
            while let Some((dir, under)) = dirs.pop() {
                for entry in self.entries(&dir).await? {
                    let path = format!("{under}/{}", last_part(&entry.path));
                    if !entry.is_file {
                        dirs.push((entry.path, path));
                    } else if let Some(path) = path.strip_suffix(VIRTUAL_FILE_METADATA_EXT) {
                        held.extend(self.held_object(cid, path).await?);
                    }
                }
            }
        }
        Ok(held)
    }

    /// The object held for `owner` at `path`, if there is one whole.
    pub async fn held_object(
        &self,
        owner: u64,
        path: &str,
    ) -> Result<Option<HeldObject>, AccountError> {
        let (object, record) = self.paths_of(owner, path)?;
        if !self.io.exists(&record).await? || !self.io.exists(&object).await? {
            return Ok(None);
        }
        let stat = self.io.stat(&object).await?;
        Ok(match from_record(self.io.read_file(&record).await?) {
            Ok((metadata, group_len)) => Some(HeldObject {
                owner,
                path: path.to_string(),
                len: stat.len,
                stored_ms: stat.modified_ms,
                metadata,
                group_len,
            }),
            Err(err) => {
                log::warn!(target: "citadel", "The record of a held object is unreadable: {err}");
                None
            }
        })
    }

    /// Where the bytes of the object held for `owner` at `path` are in the store.
    pub fn held_object_file(&self, owner: u64, path: &str) -> Result<String, AccountError> {
        self.paths_of(owner, path).map(|(object, _)| object)
    }

    /// Removes the object held for `owner` at `path`, its record first: an object without one is
    /// not held.
    pub async fn remove_held_object(&self, owner: u64, path: &str) -> Result<(), AccountError> {
        let (object, record) = self.paths_of(owner, path)?;
        self.io.remove_file(&record).await?;
        self.io.remove_file(&object).await
    }

    /// The object's file, and its record's.
    fn paths_of(&self, owner: u64, path: &str) -> Result<(String, String), AccountError> {
        let path = prepare_virtual_path(path);
        validate_virtual_path(&path)?;
        let root = setup_directory(self.home.clone())?.virtual_dir;
        let object = format!("{root}{owner}{}", path.display());
        let record = format!("{object}{VIRTUAL_FILE_METADATA_EXT}");
        Ok((object, record))
    }

    /// What is in `dir`; nothing if it was never made.
    async fn entries(&self, dir: &str) -> Result<Vec<super::file_io::DirEntry>, AccountError> {
        match self.io.exists(dir).await? {
            true => self.io.read_dir(dir).await,
            false => Ok(Vec::new()),
        }
    }
}

fn last_part(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}
