//! A whole file store moves to another (IndexedDB to OPFS in a browser) once, verified: a crash at
//! any step, or a target that does not read back, leaves the source in use and whole; the source
//! goes only after a start on the finished copy.
//!
//! Controls: drop the `verify` call (`store_copy.rs`) → `a_copy_that_does_not_read_back_stays_on_the_source`;
//! write `COPY_DONE` before copying → `a_crash_at_any_step_of_a_copy_leaves_the_source_in_use`.
#[path = "common/hooked_slots.rs"]
mod hooked_slots;
#[path = "common/migration_support.rs"]
mod migration_support;
#[path = "common/server_accounts.rs"]
mod server_accounts;

use citadel_io::tokio;
use citadel_user::backend::kv::store_copy::{copy_file_store, finish_file_store_copy, StoreCopy};
use citadel_user::backend::std_file_io::StdFileIO;
use migration_support::{Budget, Crashing};
use std::collections::BTreeMap;
use std::path::Path;

fn tree(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut dirs = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                dirs.push(path);
            } else if !path
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with(".store-copy")
            {
                // `/`-joined, as the store names files, whatever the OS separator.
                let rel = path
                    .strip_prefix(root)
                    .unwrap()
                    .iter()
                    .map(|part| part.to_string_lossy())
                    .collect::<Vec<_>>()
                    .join("/");
                let _ = out.insert(rel, std::fs::read(&path).unwrap());
            }
        }
    }
    out
}

fn source(tag: &str) -> (std::path::PathBuf, BTreeMap<String, Vec<u8>>) {
    let dir = server_accounts::fresh_dir(tag);
    let files: [(&str, Vec<u8>); 4] = [
        (
            "accounts/impersonal/7.ckv0",
            (0..3_000_000u32).map(|i| (i % 251) as u8).collect(),
        ),
        ("accounts/impersonal/7.ckv1", vec![]),
        ("virtual/7/notes.txt", b"kept".to_vec()),
        ("config/settings", vec![1, 2, 3]),
    ];
    for (rel, bytes) in &files {
        let path = dir.join("from").join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }
    std::fs::write(dir.join("from/config/half.cnactmp"), b"cut short").unwrap();
    let expected = files
        .iter()
        .map(|(rel, bytes)| (rel.to_string(), bytes.clone()))
        .collect();
    (dir, expected)
}

fn homes(dir: &Path) -> (String, String) {
    (
        dir.join("from").display().to_string(),
        dir.join("to").display().to_string(),
    )
}

#[tokio::test]
async fn a_crash_at_any_step_of_a_copy_leaves_the_source_in_use() {
    let mut steps = 0;
    for n in 1.. {
        let (dir, expected) = source(&format!("copy_crash_{n}"));
        let (from, to) = homes(&dir);
        let budget = Budget::new(n);
        let crashing = Crashing::new(budget.clone());
        let first = copy_file_store(&StdFileIO, &from, &crashing, &to).await;
        assert_eq!(
            tree(&dir.join("from")).len(),
            expected.len() + 1,
            "write {n}: the source was touched"
        );
        // The source goes only once the copy is whole, however far the crash let it get.
        let finished = finish_file_store_copy(&StdFileIO, &from, &crashing, &to).await;
        if budget.crashed() && finished.unwrap_or(false) {
            assert_eq!(
                tree(&dir.join("to")),
                expected,
                "write {n}: finished on a partial copy"
            );
            let _ = std::fs::remove_dir_all(&dir);
            steps = n;
            continue;
        }
        if !budget.crashed() {
            assert!(
                matches!(first, Ok(StoreCopy::Copied { files: 4, .. })),
                "{first:?}"
            );
            assert_eq!(tree(&dir.join("to")), expected);
            assert!(!dir.join("from").exists());
            let _ = std::fs::remove_dir_all(&dir);
            break;
        }
        let again = copy_file_store(&StdFileIO, &from, &StdFileIO, &to)
            .await
            .unwrap();
        assert!(
            matches!(
                again,
                StoreCopy::Copied { files: 4, .. } | StoreCopy::AlreadyCopied
            ),
            "write {n}: {again:?}"
        );
        assert_eq!(
            tree(&dir.join("to")),
            expected,
            "write {n}: the copy differs"
        );
        assert!(finish_file_store_copy(&StdFileIO, &from, &StdFileIO, &to)
            .await
            .unwrap());
        assert!(!dir.join("from").exists());
        let _ = std::fs::remove_dir_all(&dir);
        steps = n;
    }
    eprintln!("crash points in a copy: {steps}");
    assert!(steps >= 8, "only {steps} crash points");
}

#[tokio::test]
async fn a_copy_that_does_not_read_back_stays_on_the_source() {
    let (dir, expected) = source("copy_corrupt");
    let (from, to) = homes(&dir);
    let budget = Budget::new(usize::MAX);
    budget.corrupt(true);
    let copied = copy_file_store(&StdFileIO, &from, &Crashing::new(budget.clone()), &to)
        .await
        .unwrap();
    assert!(matches!(copied, StoreCopy::StayOnSource(_)), "{copied:?}");
    assert!(
        !dir.join("to").exists(),
        "a copy that did not verify is removed"
    );
    assert!(!finish_file_store_copy(&StdFileIO, &from, &StdFileIO, &to)
        .await
        .unwrap());
    budget.corrupt(false);
    let copied = copy_file_store(&StdFileIO, &from, &Crashing::new(budget), &to)
        .await
        .unwrap();
    assert!(
        matches!(copied, StoreCopy::Copied { files: 4, .. }),
        "{copied:?}"
    );
    assert_eq!(tree(&dir.join("to")), expected);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_target_that_already_holds_a_store_is_never_written() {
    let (dir, _) = source("copy_occupied");
    let (from, to) = homes(&dir);
    std::fs::create_dir_all(dir.join("to/accounts")).unwrap();
    std::fs::write(dir.join("to/accounts/9.ckv0"), b"someone's").unwrap();
    let copied = copy_file_store(&StdFileIO, &from, &StdFileIO, &to)
        .await
        .unwrap();
    assert!(matches!(copied, StoreCopy::StayOnSource(_)), "{copied:?}");
    assert_eq!(
        std::fs::read(dir.join("to/accounts/9.ckv0")).unwrap(),
        b"someone's"
    );
    assert!(!finish_file_store_copy(&StdFileIO, &from, &StdFileIO, &to)
        .await
        .unwrap());
    assert!(dir.join("from").exists());
    let _ = std::fs::remove_dir_all(&dir);
}
