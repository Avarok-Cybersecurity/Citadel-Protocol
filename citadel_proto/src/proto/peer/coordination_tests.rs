use super::*;
use embedded_semver::prelude::*;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Every `const NAME: Topic = Topic::new(ID)` in the crates that open coordination endpoints.
fn declared_topics() -> Vec<(String, u64, PathBuf)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut found = Vec::new();
    for dir in [root.join("src"), root.join("../citadel_wire/src")] {
        collect(&dir, &mut found);
    }
    assert!(found.len() >= 10, "the scan found only {found:?}");
    found
}

fn collect(dir: &Path, found: &mut Vec<(String, u64, PathBuf)>) {
    for entry in std::fs::read_dir(dir).expect("source directory") {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            collect(&path, found);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            let text = std::fs::read_to_string(&path).expect("source file");
            for line in text.lines() {
                let declaration = line.trim_start();
                if !(declaration.starts_with("const ") || declaration.starts_with("pub")) {
                    continue;
                }
                let Some((name, rest)) = declaration.split_once(": Topic = Topic::new(") else {
                    continue;
                };
                let name = name.rsplit(' ').next().unwrap_or(name).to_string();
                let id = rest.trim_end_matches(");").replace('_', "");
                let id =
                    u64::from_str_radix(id.trim_start_matches("0x"), 16).expect("hex topic id");
                found.push((name, id, path.clone()));
            }
        }
    }
}

/// No two coordination topics share an id: a message for one would be taken for the other's.
/// The one exception is the link-mode exchange of nodes before 0.12.12, which can only be met on
/// the id they used.
#[test]
fn every_coordination_topic_id_is_unique() {
    let mut by_id: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    for (name, id, _) in declared_topics() {
        if name != "LINK_MODE_SHARED_WITH_PATH_LOST" {
            by_id.entry(id).or_default().push(name);
        }
    }
    let shared: Vec<_> = by_id
        .into_iter()
        .filter(|(_, names)| names.len() > 1)
        .collect();
    assert!(
        shared.is_empty(),
        "topic ids in use more than once: {shared:x?}"
    );
}

/// The link-mode exchange and the shared loss of a direct route are different topics with any
/// current peer, and the exchange keeps the old id only for a peer from before the change.
#[test]
fn link_mode_and_path_lost_differ_except_for_an_older_peer() {
    let current = Some(*crate::constants::PROTOCOL_VERSION);
    assert_ne!(link_mode_topic(current), PATH_LOST);
    assert_eq!(link_mode_topic(current), LINK_MODE);
    let older = Some(Semver::new(0, 12, 11).to_u32().expect("a packable version"));
    assert_eq!(link_mode_topic(older), PATH_LOST);
    assert_eq!(link_mode_topic(None), PATH_LOST);
}
