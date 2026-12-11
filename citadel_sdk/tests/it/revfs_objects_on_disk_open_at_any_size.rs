#![cfg(not(target_family = "wasm"))]
//! An object opens again whatever its size. Its owner seals it group by group, and each sealed
//! group is longer than the plaintext it holds; a holder that kept it on disk cut it at the
//! plaintext length, so no object whose sealed form passed one default group ever opened.
//!
//! Control: give `InGroupsOf` a `group_len` of `None` in the file backend, and every object from
//! one byte under a group upwards fails with "a RE-VFS group failed to open".

#[cfg(all(test, feature = "localhost-testing"))]
mod tests {
    use crate::disk_holder::DiskHolder;
    use citadel_crypt::scramble::streaming_crypt_scrambler::{
        BytesSource, DEFAULT_BYTES_PER_GROUP as GROUP,
    };
    use citadel_io::tokio;
    use citadel_sdk::prelude::*;

    const MIB: usize = 1024 * 1024;
    const SIZES: [usize; 6] = [10, GROUP - 1, GROUP, GROUP + 1, 7 * MIB, 16 * MIB];
    type Conn = CitadelClientServerConnection<StackedRatchet>;

    /// Bytes that differ from group to group, so groups out of order are noticed.
    fn object(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i ^ (i >> 13)) as u8).collect()
    }

    fn path_of(len: usize) -> String {
        format!("/documents/{len}.bin")
    }

    async fn store(conn: &Conn, len: usize) {
        citadel_sdk::fs::write(&conn.remote, BytesSource::from(object(len)), path_of(len))
            .await
            .unwrap_or_else(|err| panic!("storing {len} bytes: {err}"));
    }

    /// `None` when the object came back whole; what went wrong otherwise.
    async fn problem(conn: &Conn, len: usize) -> Option<String> {
        match citadel_sdk::fs::read(&conn.remote, path_of(len)).await {
            Err(err) => Some(format!("{len} bytes: {err}")),
            Ok(copy) if std::fs::read(&copy).unwrap() == object(len) => None,
            Ok(_) => Some(format!("{len} bytes: the copy differs")),
        }
    }

    async fn problems(conn: &Conn) -> Vec<String> {
        let mut found = Vec::new();
        for len in SIZES {
            found.extend(problem(conn, len).await);
        }
        found
    }

    #[citadel_io::tokio::test(flavor = "multi_thread")]
    async fn an_object_opens_at_any_size_before_and_after_the_holder_restarts() {
        let holder = DiskHolder::new();
        let found = holder
            .visit(|conn| async move {
                for len in SIZES {
                    store(&conn, len).await;
                }
                problems(&conn).await
            })
            .await;
        assert_eq!(found, Vec::<String>::new());
        let found = holder
            .visit(|conn| async move { problems(&conn).await })
            .await;
        assert_eq!(found, Vec::<String>::new(), "after the holder restarted");
    }

    /// What a new recovery phrase does to each stored object: read under the old key, stored
    /// again under the new one.
    #[citadel_io::tokio::test(flavor = "multi_thread")]
    async fn a_large_object_is_re_keyed() {
        const LEN: usize = 7 * MIB;
        let holder = DiskHolder::new();
        let root = holder.root();
        let (under_new, under_old) = holder
            .visit(move |conn| async move {
                store(&conn, LEN).await;
                let copy = citadel_sdk::fs::read(&conn.remote, path_of(LEN))
                    .await
                    .expect("reading under the old key");
                DiskHolder::use_key(&root, 2);
                citadel_sdk::fs::write(&conn.remote, copy, path_of(LEN))
                    .await
                    .expect("storing under the new key");
                let under_new = problem(&conn, LEN).await;
                DiskHolder::use_key(&root, 1);
                (under_new, problem(&conn, LEN).await)
            })
            .await;
        assert_eq!(under_new, None);
        assert!(under_old.is_some(), "the old key still opens the object");
    }
}
