//! What a store holds after writes were cut short: partial files are discarded when it opens,
//! and an account file that does not read is skipped and kept, never deleted.

#![cfg(all(feature = "filesystem", not(target_family = "wasm")))]

use citadel_io::tokio;
use citadel_user::account_loader::load_file_types_by_ext;
use citadel_user::backend::file_io::{discard_interrupted_writes, PARTIAL_WRITE_EXTENSION};
use citadel_user::backend::std_file_io::StdFileIO;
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
