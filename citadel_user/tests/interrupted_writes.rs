//! What a store holds after writes were cut short: partial files are discarded when it opens,
//! and an account file that does not read is skipped and kept, never deleted.

#![cfg(all(feature = "filesystem", not(target_family = "wasm")))]

use async_trait::async_trait;
use citadel_io::tokio;
use citadel_user::account_loader::load_file_types_by_ext;
use citadel_user::backend::file_io::{
    discard_interrupted_writes, AsyncStreamWriter, DirEntry, FileIO, PARTIAL_WRITE_EXTENSION,
};
use citadel_user::backend::std_file_io::StdFileIO;
use citadel_user::misc::AccountError;
use std::path::{Path, PathBuf};

/// A directory of its own under this test target's scratch space.
fn fresh(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("interrupted-writes-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("accounts/personal")).unwrap();
    dir
}

fn files_under(dir: &Path) -> Vec<String> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        match path.is_dir() {
            true => found.extend(files_under(&path)),
            false => found.push(path.file_name().unwrap().to_string_lossy().into_owned()),
        }
    }
    found.sort();
    found
}

#[tokio::test]
async fn opening_discards_partial_files_at_every_depth_and_nothing_else() {
    let home = fresh("sweep");
    let partial = format!("1.hca.0123.{PARTIAL_WRITE_EXTENSION}");
    std::fs::write(home.join(&partial), b"").unwrap();
    std::fs::write(home.join("accounts/personal").join(&partial), b"rec").unwrap();
    std::fs::write(home.join("accounts/personal/1.hca"), b"").unwrap();
    std::fs::write(home.join("accounts/personal/2.hca"), b"record").unwrap();

    discard_interrupted_writes(&StdFileIO, home.to_str().unwrap())
        .await
        .unwrap();

    assert_eq!(files_under(&home), ["1.hca", "2.hca"]);
    std::fs::remove_dir_all(&home).unwrap();
}

#[tokio::test]
async fn an_unreadable_account_file_is_skipped_and_kept() {
    let home = fresh("loader");
    let dir = home.join("accounts/personal");
    // The fixed-width little-endian u64 the loader's bincode options read.
    let good = 7u64.to_le_bytes();
    std::fs::write(dir.join("7.hca"), good).unwrap();
    std::fs::write(dir.join("8.hca"), b"").unwrap();

    let loaded = load_file_types_by_ext::<u64>("hca", dir.to_str().unwrap(), &StdFileIO)
        .await
        .unwrap();

    assert_eq!(loaded.into_iter().map(|(v, _)| v).collect::<Vec<_>>(), [7]);
    assert_eq!(std::fs::read(dir.join("8.hca")).unwrap(), b"");
    std::fs::remove_dir_all(&home).unwrap();
}

/// An entry listed and then gone before it is examined, as a writer's partial file is once the
/// writer renames it. A dangling link is that state held still: listed, but nothing is there.
#[cfg(unix)]
#[tokio::test]
async fn an_entry_gone_before_it_is_examined_is_not_taken_for_a_directory() {
    let home = fresh("gone");
    let gone = home.join(format!("1.hca.0-1.{PARTIAL_WRITE_EXTENSION}"));
    std::os::unix::fs::symlink(home.join("nothing-here"), &gone).unwrap();
    let partial = format!("2.hca.0-2.{PARTIAL_WRITE_EXTENSION}");
    std::fs::write(home.join("accounts/personal").join(&partial), b"rec").unwrap();

    discard_interrupted_writes(&StdFileIO, home.to_str().unwrap())
        .await
        .unwrap();

    assert!(!home.join("accounts/personal").join(&partial).exists());
    let _ = std::fs::remove_file(&gone);
    std::fs::remove_dir_all(&home).unwrap();
}

/// The store a sweep walks, with a writer finishing at the moment the sweep reaches its file:
/// the partial file is renamed onto its record, and a directory the sweep listed is removed.
struct WriterFinishing(StdFileIO);

#[async_trait]
impl FileIO for WriterFinishing {
    async fn create_dir_all(&self, path: &str) -> Result<(), AccountError> {
        self.0.create_dir_all(path).await
    }
    async fn write_file(&self, path: &str, data: &[u8]) -> Result<(), AccountError> {
        self.0.write_file(path, data).await
    }
    async fn read_file(&self, path: &str) -> Result<Vec<u8>, AccountError> {
        self.0.read_file(path).await
    }
    async fn remove_file(&self, path: &str) -> Result<(), AccountError> {
        let record = path.split_once(".hca.").unwrap().0.to_string() + ".hca";
        std::fs::rename(path, record).unwrap();
        self.0.remove_file(path).await
    }
    async fn remove_dir_all(&self, path: &str) -> Result<(), AccountError> {
        self.0.remove_dir_all(path).await
    }
    async fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>, AccountError> {
        if path.ends_with("removed") {
            std::fs::remove_dir_all(path).unwrap();
        }
        self.0.read_dir(path).await
    }
    async fn create_streaming_writer(
        &self,
        path: &str,
    ) -> Result<Box<dyn AsyncStreamWriter>, AccountError> {
        self.0.create_streaming_writer(path).await
    }
}

#[tokio::test]
async fn a_writer_finishing_during_the_sweep_does_not_fail_the_open() {
    let home = fresh("finishing");
    let dir = home.join("accounts/personal");
    std::fs::write(
        dir.join(format!("3.hca.0-3.{PARTIAL_WRITE_EXTENSION}")),
        b"rec",
    )
    .unwrap();
    std::fs::create_dir_all(home.join("virtual/removed")).unwrap();

    discard_interrupted_writes(&WriterFinishing(StdFileIO), home.to_str().unwrap())
        .await
        .unwrap();

    assert_eq!(files_under(&home), ["3.hca"]);
    std::fs::remove_dir_all(&home).unwrap();
}

#[tokio::test]
async fn a_store_that_cannot_be_listed_fails_the_open() {
    let home = fresh("unlisted");
    let absent = home.join("absent");

    let swept = discard_interrupted_writes(&StdFileIO, absent.to_str().unwrap()).await;

    assert!(
        swept.is_err(),
        "a store with no directory is not an empty one"
    );
    std::fs::remove_dir_all(&home).unwrap();
}

/// An entry that is there but cannot be looked up, here a link to itself, is an error, not a
/// directory and not a file that went away.
#[cfg(unix)]
#[tokio::test]
async fn an_entry_that_cannot_be_looked_up_fails_the_open() {
    let home = fresh("loop");
    let looped = home.join(format!("4.hca.0-4.{PARTIAL_WRITE_EXTENSION}"));
    std::os::unix::fs::symlink(&looped, &looped).unwrap();

    let swept = discard_interrupted_writes(&StdFileIO, home.to_str().unwrap()).await;

    let err = format!("{:?}", swept.expect_err("a lookup that fails is reported"));
    assert!(err.contains("metadata"), "{err}");
    std::fs::remove_file(&looped).unwrap();
    std::fs::remove_dir_all(&home).unwrap();
}

/// A partial file the sweep cannot remove, and which is still there, fails the open.
#[cfg(unix)]
#[tokio::test]
async fn a_partial_file_that_cannot_be_removed_fails_the_open() {
    use std::os::unix::fs::PermissionsExt;
    let home = fresh("kept");
    let dir = home.join("accounts/personal");
    let partial = dir.join(format!("5.hca.0-5.{PARTIAL_WRITE_EXTENSION}"));
    std::fs::write(&partial, b"rec").unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();

    let swept = discard_interrupted_writes(&StdFileIO, home.to_str().unwrap()).await;

    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let err = format!("{:?}", swept.expect_err("a removal that fails is reported"));
    assert!(err.contains("remove_file"), "{err}");
    assert!(partial.exists());
    std::fs::remove_dir_all(&home).unwrap();
}
