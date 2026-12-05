//! Paths as the browser stores see them. Pure, so it is tested natively.
//!
//! The account backend builds paths with the platform separator (`/` on wasm32), often with a
//! leading or trailing one. OPFS walks them one directory handle at a time; IndexedDB keys each
//! file by its whole path. Both read a path the same way here, so the two stores agree on what a
//! path names.

use crate::backend::file_io::DirEntry;
use crate::misc::AccountError;
use std::collections::BTreeMap;

/// The segments of `path`, refusing `.` and `..`: neither store has a parent to climb to, and a
/// path that names one is a bug, not a request.
pub(crate) fn segments(path: &str) -> Result<Vec<&str>, AccountError> {
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    match segments.iter().any(|s| *s == "." || *s == "..") {
        true => Err(AccountError::io(format!(
            "a browser store path may not climb: {path}"
        ))),
        false => Ok(segments),
    }
}

/// The key a file at `path` is stored under: its segments joined by `/`.
pub(crate) fn key(path: &str) -> Result<String, AccountError> {
    let segments = segments(path)?;
    match segments.is_empty() {
        true => Err(AccountError::io("an empty browser store path".to_string())),
        false => Ok(segments.join("/")),
    }
}

/// The prefix every key under the directory `path` starts with (empty for the root).
pub(crate) fn dir_prefix(path: &str) -> Result<String, AccountError> {
    let segments = segments(path)?;
    match segments.is_empty() {
        true => Ok(String::new()),
        false => Ok(format!("{}/", segments.join("/"))),
    }
}

/// The directory `path`'s direct children, given every stored file key. A file deeper down makes
/// its first directory a child, once. Each entry's path is `path` joined with its name, as
/// `std::fs::read_dir` reports it, and a file's extension is `Path::extension`'s.
pub(crate) fn children<'a>(
    path: &str,
    keys: impl IntoIterator<Item = &'a str>,
) -> Result<Vec<DirEntry>, AccountError> {
    let prefix = dir_prefix(path)?;
    let mut found: BTreeMap<String, bool> = BTreeMap::new();
    for key in keys {
        let Some(rest) = key.strip_prefix(prefix.as_str()) else {
            continue;
        };
        match rest.split_once('/') {
            Some((dir, _)) => {
                let _dir = found.entry(dir.to_string()).or_insert(false);
            }
            None if !rest.is_empty() => {
                let _file = found.insert(rest.to_string(), true);
            }
            None => {}
        }
    }
    Ok(found
        .into_iter()
        .map(|(name, is_file)| entry(path, &name, is_file))
        .collect())
}

/// The entry `name` in the directory `dir`: its path joined as `std::fs::read_dir` reports it,
/// and a file's extension as `Path::extension` reads it.
pub(crate) fn entry(dir: &str, name: &str, is_file: bool) -> DirEntry {
    DirEntry {
        extension: is_file
            .then(|| std::path::Path::new(name).extension())
            .flatten()
            .map(|ext| ext.to_string_lossy().into_owned()),
        path: format!("{}/{name}", dir.trim_end_matches('/')),
        is_file,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listed(path: &str, keys: &[&str]) -> Vec<(String, bool, Option<String>)> {
        children(path, keys.iter().copied())
            .unwrap()
            .into_iter()
            .map(|e| (e.path, e.is_file, e.extension))
            .collect()
    }

    #[test]
    fn a_path_reads_the_same_with_or_without_its_separators() {
        assert_eq!(key("/home/accounts/1.hca").unwrap(), "home/accounts/1.hca");
        assert_eq!(key("home//accounts/1.hca/").unwrap(), "home/accounts/1.hca");
        assert_eq!(dir_prefix("/home/accounts/").unwrap(), "home/accounts/");
        assert_eq!(dir_prefix("/").unwrap(), "");
    }

    #[test]
    fn a_path_that_climbs_or_names_nothing_is_refused() {
        assert!(key("home/../etc").is_err());
        assert!(key("home/./x").is_err());
        assert!(key("/").is_err());
        assert!(children("home/..", ["home/x"]).is_err());
    }

    #[test]
    fn a_directory_lists_its_files_and_its_first_level_directories_once() {
        let keys = [
            "home/accounts/personal/7.hca",
            "home/accounts/personal/8.hca",
            "home/accounts/impersonal/9.hca",
            "home/accounts/README",
            "home/accountsx/1.hca",
            "other/1.hca",
        ];
        assert_eq!(
            listed("/home/accounts/", &keys),
            vec![
                ("/home/accounts/README".into(), true, None),
                ("/home/accounts/impersonal".into(), false, None),
                ("/home/accounts/personal".into(), false, None),
            ]
        );
        assert_eq!(
            listed("home/accounts/personal", &keys),
            vec![
                (
                    "home/accounts/personal/7.hca".into(),
                    true,
                    Some("hca".into())
                ),
                (
                    "home/accounts/personal/8.hca".into(),
                    true,
                    Some("hca".into())
                ),
            ]
        );
    }

    #[test]
    fn a_directory_nothing_was_written_under_is_empty() {
        assert!(listed("home/virtual", &["home/accounts/1.hca"]).is_empty());
    }
}
