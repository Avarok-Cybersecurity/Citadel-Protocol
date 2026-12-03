//! The account's own P2P signing key: drawn on the client at registration, saved with the
//! account, the same after a reload, never on the server's record; and drawn once, then kept,
//! for an account saved before the key existed.
//!
//! Controls (run by hand, each turns its test red):
//! - Draw no key in `ClientNetworkAccount::new` → `registering_draws_a_key_on_the_client_only`.
//! - Skip `save_cnac` in `AccountManager::p2p_signing_key` →
//!   `a_record_from_before_the_key_gets_one_once_and_keeps_it` (the reload draws another).
//! - Make `SigningKeySlot`'s `Deserialize` propagate its error → the pre-change fixture fails to load.

#[path = "common/server_accounts.rs"]
mod server_accounts;

use citadel_crypt::endpoint_crypto_container::{EndpointRatchetConstructor, PeerSessionCrypto};
use citadel_crypt::prelude::{ConstructorOpts, Toolset};
use citadel_crypt::ratchets::stacked::constructor::StackedRatchetConstructor;
use citadel_crypt::ratchets::stacked::StackedRatchet;
use citadel_io::tokio;
use citadel_types::crypto::{EncryptionAlgorithm, KemAlgorithm, SecBuffer};
use citadel_user::auth::proposed_credentials::ProposedCredentials;
use citadel_user::backend::BackendType;
use citadel_user::client_account::ClientNetworkAccount;
use citadel_user::prelude::ConnectionInfo;
use citadel_user::serialization::SyncIO;
use server_accounts::{cheap_argon, manager, Manager};

/// A client account serialized by the SDK before the key existed (Citadel-Protocol 849a4bdb).
const BEFORE_THE_KEY: &[u8] = include_bytes!("fixtures/cnac-before-signing-key.bin");
const FIXTURE_USERNAME: &str = "fixture_alice";

fn client_crypto(cid: u64) -> PeerSessionCrypto<StackedRatchet> {
    let opts = ConstructorOpts::new_vec_init(
        KemAlgorithm::MlKem768Fips203 + EncryptionAlgorithm::AES_GCM_256,
        Default::default(),
    );
    let mut alice = StackedRatchetConstructor::new_alice(opts.clone(), cid, 0).unwrap();
    let mut bob = StackedRatchetConstructor::new_bob::<Vec<u8>>(
        cid,
        opts,
        alice.stage0_alice().unwrap(),
        &[],
    )
    .unwrap();
    alice
        .stage1_alice::<Vec<u8>>(bob.stage0_bob().unwrap(), &[])
        .unwrap();
    PeerSessionCrypto::new(Toolset::new(cid, alice.finish().unwrap()), true)
}

async fn register_client(client: &Manager, username: &str) -> u64 {
    let cid = client
        .get_persistence_handler()
        .get_cid_by_username(username);
    let creds =
        ProposedCredentials::new_register("Full Name", username, SecBuffer::from("a password"))
            .await
            .unwrap();
    let conn = ConnectionInfo::new("127.0.0.1:25000").unwrap();
    client
        .register_personal_hyperlan_server(client_crypto(cid), creds, conn)
        .await
        .unwrap();
    cid
}

fn temp_dir() -> String {
    let dir = std::env::temp_dir().join(format!("citadel-signing-key-{}", uuid_like()));
    dir.to_string_lossy().into_owned()
}

fn uuid_like() -> u64 {
    use citadel_io::RngCore;
    citadel_io::thread_rng().next_u64()
}

#[tokio::test]
async fn registering_draws_a_key_on_the_client_only() {
    let client = manager(BackendType::InMemory, cheap_argon()).await;
    let cid = register_client(&client, "alice_key").await;
    let cnac = client.get_client_by_cid(cid).await.unwrap().unwrap();
    assert!(cnac.p2p_signing_key().is_some(), "drawn at registration");

    let server = manager(BackendType::InMemory, cheap_argon()).await;
    let (server_cid, _) = server_accounts::register(&server, "alice_key", "a password").await;
    let held = server.get_client_by_cid(server_cid).await.unwrap().unwrap();
    assert!(
        held.p2p_signing_key().is_none(),
        "the server's record holds no key"
    );
    assert!(server.p2p_signing_key(server_cid).await.unwrap().is_none());
}

#[tokio::test]
async fn the_key_survives_a_reload_from_disk() {
    let dir = temp_dir();
    let backend = BackendType::filesystem(&dir);
    let cid;
    let before;
    {
        let client = manager(backend.clone(), cheap_argon()).await;
        cid = register_client(&client, "alice_disk").await;
        before = client
            .p2p_signing_key(cid)
            .await
            .unwrap()
            .unwrap()
            .public_key();
    }
    let reloaded = manager(backend, cheap_argon()).await;
    let after = reloaded
        .p2p_signing_key(cid)
        .await
        .unwrap()
        .unwrap()
        .public_key();
    assert_eq!(before, after, "the same key after the agent restarts");
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn a_record_from_before_the_key_gets_one_once_and_keeps_it() {
    let loaded = ClientNetworkAccount::<StackedRatchet, StackedRatchet>::deserialize_from_vector(
        BEFORE_THE_KEY,
    )
    .expect("a record written before the key still loads");
    assert_eq!(loaded.get_username(), FIXTURE_USERNAME);
    assert!(
        loaded.p2p_signing_key().is_none(),
        "it was written without one"
    );

    let dir = temp_dir();
    let backend = BackendType::filesystem(&dir);
    let cid = loaded.get_cid();
    let first;
    {
        let client = manager(backend.clone(), cheap_argon()).await;
        client
            .get_persistence_handler()
            .save_cnac(&loaded)
            .await
            .unwrap();
        first = client
            .p2p_signing_key(cid)
            .await
            .unwrap()
            .unwrap()
            .public_key();
        let again = client
            .p2p_signing_key(cid)
            .await
            .unwrap()
            .unwrap()
            .public_key();
        assert_eq!(first, again, "drawn once");
    }
    let reloaded = manager(backend, cheap_argon()).await;
    let kept = reloaded
        .p2p_signing_key(cid)
        .await
        .unwrap()
        .unwrap()
        .public_key();
    assert_eq!(first, kept, "saved with the account");
    let _ = std::fs::remove_dir_all(dir);
}
