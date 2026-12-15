#![allow(dead_code)]
//! A raw byte search of what a node keeps on disk: every file under its directory, read whole; and
//! the canaries key material gives. The browser stores' search (`browser_raw`) uses the latter.
use std::path::{Path, PathBuf};

/// Every file under `dir`, with its bytes.
pub fn files(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let (mut found, mut dirs) = (Vec::new(), vec![dir.to_path_buf()]);
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).unwrap().flatten() {
            let path = entry.path();
            match entry.file_type().unwrap().is_dir() {
                true => dirs.push(path),
                false => found.push((path.clone(), std::fs::read(&path).unwrap())),
            }
        }
    }
    found
}

/// The bytes of every file under `dir`.
pub fn contents(dir: &Path) -> Vec<Vec<u8>> {
    files(dir).into_iter().map(|(_, bytes)| bytes).collect()
}

pub fn holds(bytes: &[u8], needle: &[u8]) -> bool {
    bytes.windows(needle.len()).any(|at| at == needle)
}

/// The files under `dir` whose name passes `named` and that hold any of `needles`.
pub fn holding(dir: &Path, named: impl Fn(&str) -> bool, needles: &[Vec<u8>]) -> Vec<PathBuf> {
    files(dir)
        .into_iter()
        .filter(|(path, _)| named(&path.file_name().unwrap().to_string_lossy()))
        .filter(|(_, bytes)| needles.iter().any(|needle| holds(bytes, needle)))
        .map(|(path, _)| path)
        .collect()
}

/// Key material as canaries: the 32-byte windows of `old` (a value's serialization before it was
/// replaced) that `new` does not hold, and that `stored` (the files before the replacement) did.
/// Every eighth offset, then at most 64 of them spread over the value (a search for each is a scan
/// of the whole store); requires enough of them to mean something.
pub fn old_only_windows(stored: &[Vec<u8>], old: &[u8], new: &[u8]) -> Vec<Vec<u8>> {
    let windows: Vec<Vec<u8>> = (0..old.len().saturating_sub(32))
        .step_by(8)
        .map(|at| old[at..at + 32].to_vec())
        .filter(|window| !holds(new, window))
        .filter(|window| stored.iter().any(|bytes| holds(bytes, window)))
        .collect();
    let spread = windows.len().div_ceil(64).max(1);
    let windows: Vec<Vec<u8>> = windows.into_iter().step_by(spread).collect();
    assert!(
        windows.len() >= 8,
        "only {} windows of the old value are on disk and not in the new",
        windows.len()
    );
    windows
}
