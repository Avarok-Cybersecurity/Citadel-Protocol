#![cfg(not(target_family = "wasm"))]
//! A file read from a store asynchronously, as a browser's are, arrives like one read from a
//! path; so does a file with nothing in it; and an object stored in groups of its owner's own
//! size opens again from a holder that keeps it on disk.

#[cfg(all(test, feature = "localhost-testing"))]
mod tests {
    use crate::disk_holder::DiskHolder;
    use citadel_crypt::scramble::streaming_crypt_scrambler::BytesSource;
    use citadel_io::tokio;
    use citadel_sdk::prelude::*;
    use citadel_user::backend::stored_object::StoredObject;

    const GROUP: usize = 3 * 1024 * 1024;

    fn object(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i ^ (i >> 13)) as u8).collect()
    }

    #[citadel_io::tokio::test(flavor = "multi_thread")]
    async fn a_file_in_a_store_is_sent_whole() {
        let holder = DiskHolder::new();
        let store = holder.owner_store();
        let received = holder.received_dir();
        let sent: Vec<(String, Vec<u8>)> = [0, 1, GROUP, 2 * GROUP + 5]
            .into_iter()
            .map(|len| (format!("{len}.bin"), object(len)))
            .collect();
        let files = sent.clone();
        holder
            .visit(move |conn| async move {
                for (name, data) in files {
                    let path = format!("{}/{name}", store.home);
                    store.io.write_file(&path, &data).await.unwrap();
                    let source = StoredObject::open(store.io.clone(), path).await.unwrap();
                    conn.remote
                        .send_file(source)
                        .await
                        .unwrap_or_else(|err| panic!("{name}: {err}"));
                }
            })
            .await;
        for (name, data) in sent {
            let arrived = received
                .read_dir()
                .unwrap()
                .map(|account| account.unwrap().path().join(&name))
                .find(|path| path.exists())
                .unwrap_or_else(|| panic!("{name} never arrived"));
            assert!(std::fs::read(arrived).unwrap() == data, "{name} differs");
        }
    }

    #[citadel_io::tokio::test(flavor = "multi_thread")]
    async fn an_object_in_groups_of_its_owners_size_opens_again() {
        const LEN: usize = 500_000;
        let holder = DiskHolder::new();
        let copy = holder
            .visit(|conn| async move {
                conn.remote
                    .remote_encrypted_virtual_filesystem_push_custom_chunking(
                        BytesSource::from(object(LEN)),
                        "/odd.bin",
                        64 * 1024,
                        SecurityLevel::Standard,
                    )
                    .await
                    .unwrap();
                citadel_sdk::fs::read(&conn.remote, "/odd.bin").await
            })
            .await
            .expect("the object did not open");
        assert!(std::fs::read(copy).unwrap() == object(LEN));
    }
}
