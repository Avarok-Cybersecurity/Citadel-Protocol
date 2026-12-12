//! [`super`] against a store that behaves as OPFS does where it matters: a file is listed, empty,
//! once a stream is opened on it, what a stream writes reaches the file only at close, and the
//! worker can be killed between any two calls (after which every call fails, as a dead worker's
//! would).

use super::*;
use crate::backend::file_io::PARTIAL_WRITE_EXTENSION;
use futures::executor::block_on;
use std::cell::RefCell;
use std::collections::BTreeMap;

const KILLED: &str = "the worker was killed";

struct Opfs {
    files: RefCell<BTreeMap<String, Vec<u8>>>,
    /// Calls left before the worker is killed.
    calls_left: RefCell<usize>,
}

impl Opfs {
    fn new(files: &[(&str, &[u8])], calls_left: usize) -> Self {
        let files = files.iter().map(|(n, d)| (n.to_string(), d.to_vec()));
        Self {
            files: RefCell::new(files.collect()),
            calls_left: RefCell::new(calls_left),
        }
    }

    fn call(&self) -> Result<(), &'static str> {
        let mut left = self.calls_left.borrow_mut();
        match *left {
            0 => Err(KILLED),
            _ => {
                *left -= 1;
                Ok(())
            }
        }
    }

    /// What a reader of the directory finds after the kill, partial files aside.
    fn records(&self) -> BTreeMap<String, Vec<u8>> {
        let partial = format!(".{PARTIAL_WRITE_EXTENSION}");
        let files = self.files.borrow();
        let records = files.iter().filter(|(name, _)| !name.ends_with(&partial));
        records.map(|(n, d)| (n.clone(), d.clone())).collect()
    }
}

#[async_trait(?Send)]
impl Folder for Opfs {
    type Stream = (String, RefCell<Vec<u8>>);
    type Error = &'static str;

    async fn holds(&self, name: &str) -> Result<bool, Self::Error> {
        self.call()?;
        Ok(self.files.borrow().contains_key(name))
    }

    async fn open(&self, name: &str) -> Result<Self::Stream, Self::Error> {
        self.call()?;
        let _listed = self.files.borrow_mut().entry(name.to_string()).or_default();
        Ok((name.to_string(), RefCell::new(Vec::new())))
    }

    async fn put(&self, stream: &Self::Stream, data: &[u8]) -> Result<(), Self::Error> {
        self.call()?;
        stream.1.borrow_mut().extend_from_slice(data);
        Ok(())
    }

    async fn close(&self, (name, written): Self::Stream) -> Result<(), Self::Error> {
        self.call()?;
        let _old = self.files.borrow_mut().insert(name, written.into_inner());
        Ok(())
    }

    async fn discard(&self, _given_up: Self::Stream) -> Result<(), Self::Error> {
        self.call()
    }

    async fn remove(&self, name: &str) -> Result<(), Self::Error> {
        self.call()?;
        let removed = self.files.borrow_mut().remove(name);
        removed.map(drop).ok_or("no such file")
    }

    async fn rename(&self, from: &str, to: &str) -> Result<(), Self::Error> {
        self.call()?;
        let mut files = self.files.borrow_mut();
        let moved = files.remove(from).ok_or("no such file")?;
        let _replaced = files.insert(to.to_string(), moved);
        Ok(())
    }
}

/// A record written in two chunks, as the streaming writer does, by a worker killed after
/// `calls_left` calls; and what a reader then finds under `name`.
fn cut_short(files: &[(&str, &[u8])], calls_left: usize) -> (bool, Option<Vec<u8>>, usize) {
    let opfs = Opfs::new(files, calls_left);
    let finished = block_on(async {
        let pending = begin(&opfs, "1.hca").await?;
        put(&opfs, &pending, b"rec").await?;
        put(&opfs, &pending, b"ord").await?;
        commit(&opfs, pending).await
    })
    .is_ok();
    let records = opfs.records();
    (finished, records.get("1.hca").cloned(), records.len())
}

#[test]
fn a_first_write_cut_short_leaves_no_file_or_the_whole_record() {
    let mut outcomes = Vec::new();
    for calls_left in 0..=8 {
        let (finished, found, records) = cut_short(&[], calls_left);
        assert!(
            found.is_none() || found.as_deref() == Some(b"record".as_slice()),
            "killed after {calls_left} calls, a reader found {found:?}"
        );
        assert!(records <= 1, "a partial file was read as a record");
        assert_eq!(finished, found.is_some(), "after {calls_left} calls");
        outcomes.push(finished);
    }
    assert_eq!(outcomes.first(), Some(&false), "no kill point was tried");
    assert_eq!(outcomes.last(), Some(&true), "the write never finished");
}

#[test]
fn a_rewrite_cut_short_leaves_the_previous_record_or_the_new_one() {
    for calls_left in 0..=8 {
        let (finished, found, _) = cut_short(&[("1.hca", b"before")], calls_left);
        let expected: &[u8] = if finished { b"record" } else { b"before" };
        assert_eq!(found.as_deref(), Some(expected), "after {calls_left} calls");
    }
}

#[test]
fn a_rewrite_replaces_the_file_in_place() {
    let opfs = Opfs::new(&[("1.hca", b"before")], usize::MAX);
    block_on(write(&opfs, "1.hca", b"after")).unwrap();
    assert_eq!(
        opfs.files.into_inner().into_iter().collect::<Vec<_>>(),
        [("1.hca".to_string(), b"after".to_vec())]
    );
}

#[test]
fn two_first_writes_to_one_name_fill_different_partial_files() {
    let opfs = Opfs::new(&[], usize::MAX);
    let first = block_on(begin(&opfs, "1.hca")).unwrap();
    let second = block_on(begin(&opfs, "1.hca")).unwrap();
    assert_eq!(opfs.files.borrow().len(), 2);
    assert!(
        opfs.records().is_empty(),
        "a partial file reads as a record"
    );
    block_on(put(&opfs, &first, b"one")).unwrap();
    block_on(put(&opfs, &second, b"two")).unwrap();
    block_on(commit(&opfs, first)).unwrap();
    block_on(commit(&opfs, second)).unwrap();
    assert_eq!(opfs.records()["1.hca"], b"two");
}

#[test]
fn a_write_given_up_leaves_what_was_there_and_nothing_else() {
    for before in [&[][..], &[("1.hca", &b"before"[..])][..]] {
        let opfs = Opfs::new(before, usize::MAX);
        let pending = block_on(begin(&opfs, "1.hca")).unwrap();
        block_on(put(&opfs, &pending, b"after")).unwrap();
        block_on(abort(&opfs, pending)).unwrap();
        assert_eq!(
            opfs.files.into_inner(),
            Opfs::new(before, 0).files.into_inner()
        );
    }
}
