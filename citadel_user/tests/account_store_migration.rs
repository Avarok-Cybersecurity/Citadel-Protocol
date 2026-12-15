//! Whole-account files move into record stores once, verified, keeping the old file until the
//! next good start; a crash at any step of either start, or a store that does not read back as
//! written, loses nothing.
//!
//! Controls (each makes a test here fail): remove the whole-account file before the records are
//! written (`migrate.rs`) → `a_crash_at_any_step_of_a_migration_loses_nothing`; skip
//! `stored_exactly` and `equivalent` → `a_store_that_does_not_read_back_keeps_the_old_file`;
//! trust an unmarked store beside a whole-account file → the crash test.
#[path = "common/hooked_slots.rs"]
mod hooked_slots;
#[path = "common/migration_support.rs"]
mod migration_support;
#[path = "common/server_accounts.rs"]
mod server_accounts;

use citadel_io::tokio;
use migration_support::{connect, files_with, legacy_home, values, Budget, Crashing};
use std::sync::Arc;

#[tokio::test]
async fn an_account_on_a_whole_account_file_moves_into_a_record_store() {
    let (dir, cid, expected) = legacy_home("migrate_plain").await;
    let first = connect(
        &dir,
        Arc::new(citadel_user::backend::std_file_io::StdFileIO),
    )
    .await
    .unwrap();
    assert!(first.accounts_kept_on_whole_files().is_empty());
    assert_eq!(values(&first, cid).await, expected);
    assert!(
        !files_with(&dir, "hca").is_empty(),
        "the old file stays until the next good start"
    );
    drop(first);
    let second = connect(
        &dir,
        Arc::new(citadel_user::backend::std_file_io::StdFileIO),
    )
    .await
    .unwrap();
    assert_eq!(values(&second, cid).await, expected);
    assert!(
        files_with(&dir, "hca").is_empty(),
        "the next good start removes it"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Crashes the `start`th start (0: the migration, 1: the start that removes the old file) at its
/// `n`th write, for every `n` until a start finishes; then starts twice cleanly.
async fn crash_every_step_of(start: usize) -> usize {
    for n in 1.. {
        let (dir, cid, expected) = legacy_home(&format!("migrate_crash_{start}_{n}")).await;
        let mut crashed = false;
        for this in 0..=start {
            let budget = Budget::new(if this == start { n } else { usize::MAX });
            let _started = connect(&dir, Arc::new(Crashing::new(budget.clone()))).await;
            crashed = budget.crashed();
        }
        for _ in 0..2 {
            let clean = Arc::new(citadel_user::backend::std_file_io::StdFileIO);
            let backend = connect(&dir, clean)
                .await
                .expect("a clean start after a crash");
            assert_eq!(
                values(&backend, cid).await,
                expected,
                "start {start} crashed at write {n}"
            );
        }
        assert!(
            files_with(&dir, "hca").is_empty(),
            "start {start}, write {n}: the old file stays"
        );
        let _ = std::fs::remove_dir_all(&dir);
        if !crashed {
            return n - 1;
        }
    }
    unreachable!()
}

#[tokio::test]
async fn a_crash_at_any_step_of_a_migration_loses_nothing() {
    let (migration, finish) = (crash_every_step_of(0).await, crash_every_step_of(1).await);
    eprintln!("crash points: {migration} in the migration, {finish} in the start after it");
    assert!(
        migration >= 6 && finish >= 2,
        "{migration} / {finish}: the crashes did not reach the steps"
    );
}

#[tokio::test]
async fn a_store_that_does_not_read_back_keeps_the_old_file() {
    let (dir, cid, mut expected) = legacy_home("migrate_corrupt").await;
    let budget = Budget::new(usize::MAX);
    budget.corrupt(true);
    let first = connect(&dir, Arc::new(Crashing::new(budget.clone())))
        .await
        .unwrap();
    let kept = first.accounts_kept_on_whole_files();
    assert!(
        kept.iter().any(|(kept, _)| *kept == cid),
        "not reported: {kept:?}"
    );
    assert_eq!(values(&first, cid).await, expected);
    use citadel_user::backend::BackendConnection;
    let written = first.store_byte_map_value(cid, 0, "chat", "later", b"on the old file".to_vec());
    let _ = written.await.unwrap();
    let _ = expected.insert("later".to_string(), b"on the old file".to_vec());
    drop(first);
    budget.corrupt(false);
    for _ in 0..2 {
        let backend = connect(&dir, Arc::new(Crashing::new(budget.clone())))
            .await
            .unwrap();
        assert!(backend.accounts_kept_on_whole_files().is_empty());
        assert_eq!(values(&backend, cid).await, expected);
    }
    assert!(files_with(&dir, "hca").is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_file_the_release_before_signing_keys_wrote_migrates() {
    type Account = citadel_user::prelude::ClientNetworkAccount<
        citadel_crypt::ratchets::stacked::StackedRatchet,
        citadel_crypt::ratchets::stacked::StackedRatchet,
    >;
    use citadel_user::serialization::SyncIO;
    let bytes = include_bytes!("fixtures/cnac-before-signing-key.bin");
    let account = Account::deserialize_from_vector(bytes).unwrap();
    let (cid, kind) = (
        account.get_cid(),
        if account.is_personal() {
            "personal"
        } else {
            "impersonal"
        },
    );
    let dir = server_accounts::fresh_dir("migrate_fixture");
    let accounts = dir.join("accounts").join(kind);
    std::fs::create_dir_all(&accounts).unwrap();
    std::fs::write(accounts.join(format!("{cid}.hca")), bytes).unwrap();
    for _ in 0..2 {
        let clean = Arc::new(citadel_user::backend::std_file_io::StdFileIO);
        let backend = connect(&dir, clean).await.unwrap();
        assert!(backend.accounts_kept_on_whole_files().is_empty());
        use citadel_user::backend::BackendConnection;
        let loaded = backend
            .get_cnac_by_cid(cid)
            .await
            .unwrap()
            .expect("the account loads");
        assert_eq!(loaded.get_username(), account.get_username());
    }
    assert!(files_with(&dir, "hca").is_empty());
    assert_eq!(files_with(&dir, "ckv0").len(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}
