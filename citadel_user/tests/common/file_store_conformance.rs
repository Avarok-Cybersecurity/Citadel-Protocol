//! What every file store does, whichever it is: the standard filesystem, the Origin Private File
//! System, or IndexedDB. `conformance!` makes one test of each case for a store.
//!
//! Each case gets a directory of its own, which no other test or run uses.

use citadel_user::backend::file_io::{discard_interrupted_writes, FileIO};
use std::path::{Path, PathBuf};

/// Around the length of IndexedDB's chunks (1 MiB), where a range crosses from one to the next.
const CHUNK: usize = 1024 * 1024;

/// Bytes that differ from chunk to chunk, so a chunk read in another's place is noticed.
pub fn contents(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i ^ (i >> 11)) as u8).collect()
}

async fn stream(io: &dyn FileIO, path: &str, pieces: &[&[u8]]) {
    let mut writer = io.create_streaming_writer(path).await.unwrap();
    for piece in pieces {
        writer.write_chunk(piece).await.unwrap();
    }
    writer.finish().await.unwrap();
}

/// The last component of a listed path. A path is read as a path, so a store that joins with its
/// platform's separator (`\` on Windows) is read as one that joins with `/`.
fn name_of(path: &str) -> String {
    let name = Path::new(path).file_name().and_then(|name| name.to_str());
    name.unwrap_or_else(|| panic!("{path} names no entry"))
        .into()
}

/// The names of the files in `dir`.
async fn names(io: &dyn FileIO, dir: &str) -> Vec<String> {
    let entries = io.read_dir(dir).await.unwrap();
    let mut names: Vec<String> = entries.iter().map(|entry| name_of(&entry.path)).collect();
    names.sort();
    names
}

pub async fn files_and_directories(io: &dyn FileIO, root: &str) {
    io.create_dir_all(&format!("{root}/a/b")).await.unwrap();
    for (name, data) in [
        ("a/b/1.hca", "one"),
        ("a/2.hca", "two"),
        ("a/2.hca", "two!"),
    ] {
        io.write_file(&format!("{root}/{name}"), data.as_bytes())
            .await
            .unwrap();
    }
    let two = format!("{root}/a/2.hca");
    assert_eq!(io.read_file(&two).await.unwrap(), b"two!");

    // Compared as paths, component by component: the same entries, whichever separator joined them.
    let mut listed: Vec<(PathBuf, bool, Option<String>)> = io
        .read_dir(&format!("{root}/a"))
        .await
        .unwrap()
        .into_iter()
        .map(|e| (PathBuf::from(e.path), e.is_file, e.extension))
        .collect();
    listed.sort();
    let a = Path::new(root).join("a");
    let expected = [
        (a.join("2.hca"), true, Some("hca".into())),
        (a.join("b"), false, None),
    ];
    assert_eq!(listed, expected);
    // What a listing names opens: the sweep, the account loader and removal all hand it back.
    for (path, is_file, _) in &listed {
        let path = path.to_str().unwrap();
        assert!(io.exists(path).await.unwrap(), "{path} is not there");
        assert!(!is_file || io.read_file(path).await.unwrap() == b"two!");
    }

    let there = |path: &str| {
        let path = format!("{root}/{path}");
        async move { io.exists(&path).await.unwrap() }
    };
    assert!(there("a/2.hca").await && there("a/b").await && there("a/b/1.hca").await);
    assert!(!there("a/2").await && !there("a/hca").await && !there("none/2.hca").await);

    io.remove_file(&two).await.unwrap();
    assert!(!there("a/2.hca").await);
    assert!(io.read_file(&two).await.is_err());
    io.remove_dir_all(&format!("{root}/a")).await.unwrap();
    assert!(io.read_file(&format!("{root}/a/b/1.hca")).await.is_err());
}

pub async fn a_file_reads_back_by_range_however_it_was_written(io: &dyn FileIO, root: &str) {
    let len = 2 * CHUNK + CHUNK / 2 + 7;
    let data = contents(len);
    io.create_dir_all(root).await.unwrap();
    let (streamed, whole) = (format!("{root}/streamed"), format!("{root}/whole"));
    // Pieces that line up with nothing.
    stream(io, &streamed, &data.chunks(700_001).collect::<Vec<_>>()).await;
    io.write_file(&whole, &data).await.unwrap();

    for path in [&streamed, &whole] {
        assert_eq!(io.stat(path).await.unwrap().len, len as u64);
        assert!(io.read_file(path).await.unwrap() == data, "{path}: whole");
        for (offset, want) in [
            (0, 10),
            (0, CHUNK),
            (CHUNK - 3, 6),
            (CHUNK, CHUNK),
            (CHUNK - 1, CHUNK + 2),
            (len - 5, 5),
            (len - 5, 500),
            (0, len + 1),
            (3, 0),
            (len, 1),
            (len + CHUNK, 1),
        ] {
            let read = io.read_range(path, offset as u64, want).await.unwrap();
            let from = offset.min(len);
            let to = (offset + want).min(len).max(from);
            assert!(read == data[from..to], "{path}: {want} bytes from {offset}");
        }
    }
    let nowhere = format!("{root}/nowhere");
    assert!(io.stat(&nowhere).await.is_err());
    assert!(io.read_range(&nowhere, 0, 1).await.is_err());
}

pub async fn an_empty_file_is_a_file(io: &dyn FileIO, root: &str) {
    io.create_dir_all(root).await.unwrap();
    let path = format!("{root}/empty");
    stream(io, &path, &[]).await;
    assert_eq!(io.stat(&path).await.unwrap().len, 0);
    assert_eq!(io.read_file(&path).await.unwrap(), b"");
    assert_eq!(io.read_range(&path, 0, 10).await.unwrap(), b"");
    assert_eq!(names(io, root).await, ["empty"]);
}

/// Until `finish` the path holds what it held; after `abort` too, and nothing else is left.
pub async fn a_stream_shows_nothing_until_it_finishes(io: &dyn FileIO, root: &str) {
    io.create_dir_all(root).await.unwrap();
    let (new, old) = (format!("{root}/new"), format!("{root}/old"));
    io.write_file(&old, b"before").await.unwrap();
    for (path, finish) in [(&new, false), (&old, false), (&old, true), (&new, true)] {
        let mut writer = io.create_streaming_writer(path).await.unwrap();
        writer.write_chunk(&contents(CHUNK + 1)).await.unwrap();
        match path == &old {
            true => assert_eq!(io.read_file(path).await.unwrap(), b"before"),
            false => assert!(io.read_file(path).await.is_err()),
        }
        if finish {
            writer.finish().await.unwrap();
            assert!(io.read_file(path).await.unwrap() == contents(CHUNK + 1));
        } else {
            writer.abort().await.unwrap();
            assert_eq!(names(io, root).await, ["old"]);
        }
    }
    assert_eq!(names(io, root).await, ["new", "old"]);
}

/// As a process that ends mid-write leaves it: nothing at the path, and what is left beside it
/// goes when the store is next opened.
pub async fn a_stream_cut_short_is_swept(io: &dyn FileIO, root: &str) {
    io.create_dir_all(root).await.unwrap();
    io.write_file(&format!("{root}/kept"), b"kept")
        .await
        .unwrap();
    let path = format!("{root}/new");
    let mut writer = io.create_streaming_writer(&path).await.unwrap();
    writer.write_chunk(&contents(3 * CHUNK)).await.unwrap();
    drop(writer);
    assert!(io.read_file(&path).await.is_err());
    discard_interrupted_writes(io, root).await.unwrap();
    assert_eq!(names(io, root).await, ["kept"]);
}

/// A file replaced by a shorter one, or removed and written again, holds nothing of the first.
pub async fn a_replaced_file_is_only_the_new_one(io: &dyn FileIO, root: &str) {
    io.create_dir_all(root).await.unwrap();
    let path = format!("{root}/file");
    let (long, short) = (contents(3 * CHUNK), vec![9; CHUNK + 1]);
    stream(io, &path, &[&long]).await;
    stream(io, &path, &[&short]).await;
    assert!(io.read_file(&path).await.unwrap() == short);
    io.write_file(&path, b"whole").await.unwrap();
    assert_eq!(io.read_file(&path).await.unwrap(), b"whole");
    stream(io, &path, &[&short]).await;
    io.remove_file(&path).await.unwrap();
    assert!(io.read_file(&path).await.is_err());
    stream(io, &path, &[b"again"]).await;
    assert_eq!(io.read_file(&path).await.unwrap(), b"again");
    assert_eq!(names(io, root).await, ["file"]);
}

/// Two tabs, or two transfers, writing one path: the last to finish is there, whole.
pub async fn two_streams_to_one_path_do_not_mix(io: &dyn FileIO, root: &str) {
    io.create_dir_all(root).await.unwrap();
    let path = format!("{root}/file");
    let (a, b) = (vec![1; CHUNK + 5], vec![2; 2 * CHUNK + 5]);
    let mut first = io.create_streaming_writer(&path).await.unwrap();
    let mut second = io.create_streaming_writer(&path).await.unwrap();
    first.write_chunk(&a[..CHUNK]).await.unwrap();
    second.write_chunk(&b[..CHUNK]).await.unwrap();
    first.write_chunk(&a[CHUNK..]).await.unwrap();
    first.finish().await.unwrap();
    assert!(io.read_file(&path).await.unwrap() == a);
    second.write_chunk(&b[CHUNK..]).await.unwrap();
    second.finish().await.unwrap();
    assert!(io.read_file(&path).await.unwrap() == b);
    assert_eq!(names(io, root).await, ["file"]);
}

/// 255 bytes, the most a name may be: writing it needs no longer one.
pub async fn the_longest_name_is_written_and_streamed(io: &dyn FileIO, root: &str) {
    io.create_dir_all(root).await.unwrap();
    let name = format!("{}.txt", "n".repeat(251));
    let path = format!("{root}/{name}");
    stream(io, &path, &[b"streamed"]).await;
    assert_eq!(io.read_file(&path).await.unwrap(), b"streamed");
    assert_eq!(names(io, root).await, [name]);
}

/// Makes a test of every case, marked `#[$test]`, over the store and directory `$store` gives.
#[macro_export]
macro_rules! conformance {
    ([$test:path] $store:expr) => {
        $crate::conformance!(@each [$test] $store;
            files_and_directories
            a_file_reads_back_by_range_however_it_was_written
            an_empty_file_is_a_file
            a_stream_shows_nothing_until_it_finishes
            a_stream_cut_short_is_swept
            a_replaced_file_is_only_the_new_one
            two_streams_to_one_path_do_not_mix
            the_longest_name_is_written_and_streamed
        );
    };
    (@each [$test:path] $store:expr; $first:ident $($rest:ident)*) => {
        #[$test]
        async fn $first() {
            let (io, root) = $store;
            $crate::file_store_conformance::$first(&io, &root).await;
        }
        $crate::conformance!(@each [$test] $store; $($rest)*);
    };
    (@each [$test:path] $store:expr;) => {};
}
