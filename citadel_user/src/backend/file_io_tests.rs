//! What a store that implements only what it must gets from the trait's defaults.

use super::*;
use citadel_io::tokio;
use std::collections::BTreeMap;
use std::sync::Mutex;

/// Files by path, in memory; a directory is whatever a file's path passes through.
#[derive(Default)]
struct Bare(Mutex<BTreeMap<String, Vec<u8>>>);

fn missing(path: &str) -> AccountError {
    AccountError::msg(format!("nothing at {path}"))
}

struct Discarded;

#[async_trait]
impl AsyncStreamWriter for Discarded {
    async fn write_chunk(&mut self, _data: &[u8]) -> Result<(), AccountError> {
        Ok(())
    }
    async fn finish(self: Box<Self>) -> Result<(), AccountError> {
        Ok(())
    }
}

#[async_trait]
impl FileIO for Bare {
    async fn create_dir_all(&self, _path: &str) -> Result<(), AccountError> {
        Ok(())
    }
    async fn write_file(&self, path: &str, data: &[u8]) -> Result<(), AccountError> {
        let _replaced = self.0.lock().unwrap().insert(path.into(), data.to_vec());
        Ok(())
    }
    async fn read_file(&self, path: &str) -> Result<Vec<u8>, AccountError> {
        self.0
            .lock()
            .unwrap()
            .get(path)
            .cloned()
            .ok_or_else(|| missing(path))
    }
    async fn remove_file(&self, path: &str) -> Result<(), AccountError> {
        self.0
            .lock()
            .unwrap()
            .remove(path)
            .map(drop)
            .ok_or_else(|| missing(path))
    }
    async fn remove_dir_all(&self, path: &str) -> Result<(), AccountError> {
        self.0
            .lock()
            .unwrap()
            .retain(|file, _| !file.starts_with(path));
        Ok(())
    }
    async fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>, AccountError> {
        let files = self.0.lock().unwrap();
        let listed = files.keys().filter_map(|file| {
            let (dir, _) = file.rsplit_once(['/', '\\'])?;
            (dir == path).then(|| DirEntry {
                path: file.clone(),
                is_file: true,
                extension: None,
            })
        });
        Ok(listed.collect())
    }
    async fn create_streaming_writer(
        &self,
        _path: &str,
    ) -> Result<Box<dyn AsyncStreamWriter>, AccountError> {
        Ok(Box::new(Discarded))
    }
}

#[tokio::test]
async fn stat_is_the_length_of_what_reads_back() {
    let io = Bare::default();
    io.write_file("d/f", b"twelve bytes").await.unwrap();
    let stat = io.stat("d/f").await.unwrap();
    assert_eq!((stat.len, stat.modified_ms), (12, None));
    assert!(io.stat("d/none").await.is_err());
}

#[tokio::test]
async fn exists_finds_a_name_in_its_directory_whichever_separator_joins_it() {
    let io = Bare::default();
    io.write_file("d/f", b"").await.unwrap();
    io.write_file("w\\f", b"").await.unwrap();
    assert!(io.exists("d/f").await.unwrap());
    assert!(io.exists("w\\f").await.unwrap());
    assert!(!io.exists("d/g").await.unwrap());
    assert!(!io.exists("d/f.x").await.unwrap());
}

#[tokio::test]
async fn read_range_stops_at_the_end_of_the_file() {
    let io = Bare::default();
    io.write_file("d/f", b"0123456789").await.unwrap();
    assert_eq!(io.read_range("d/f", 2, 3).await.unwrap(), b"234");
    assert_eq!(io.read_range("d/f", 8, 5).await.unwrap(), b"89");
    assert_eq!(io.read_range("d/f", 20, 5).await.unwrap(), b"");
    assert_eq!(
        io.read_range("d/f", u64::MAX, usize::MAX).await.unwrap(),
        b""
    );
    assert!(io.read_range("d/none", 0, 1).await.is_err());
}

#[tokio::test]
async fn room_is_unknown_and_an_abort_gives_the_write_up() {
    let io = Bare::default();
    assert_eq!(io.available_bytes().await.unwrap(), None);
    let mut writer = io.create_streaming_writer("d/f").await.unwrap();
    writer.write_chunk(b"part").await.unwrap();
    writer.abort().await.unwrap();
    assert!(io.read_file("d/f").await.is_err());
}
