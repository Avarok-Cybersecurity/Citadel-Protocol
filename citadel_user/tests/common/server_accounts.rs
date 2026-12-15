#![allow(dead_code)]
//! Server-side accounts for the account-layer tests: an account manager with explicit, cheap
//! Argon2 settings, and accounts registered on it.
use citadel_crypt::argon::argon_container::{
    ArgonDefaultServerSettings, ArgonSettings, ARGON_FLOOR_LANES, ARGON_FLOOR_MEM_COST,
    ARGON_FLOOR_TIME_COST,
};
use citadel_crypt::endpoint_crypto_container::{EndpointRatchetConstructor, PeerSessionCrypto};
use citadel_crypt::prelude::{ConstructorOpts, Toolset};
use citadel_crypt::ratchets::stacked::constructor::StackedRatchetConstructor;
use citadel_crypt::ratchets::stacked::StackedRatchet;
use citadel_types::crypto::{EncryptionAlgorithm, KemAlgorithm, SecBuffer};
use citadel_user::account_manager::AccountManager;
use citadel_user::auth::proposed_credentials::ProposedCredentials;
use citadel_user::backend::BackendType;
use citadel_user::prelude::ConnectionInfo;

pub type Manager = AccountManager<StackedRatchet, StackedRatchet>;

/// Below the floor on purpose: these tests are about accounts, not password hashing.
pub fn cheap_argon() -> ArgonDefaultServerSettings {
    ArgonDefaultServerSettings {
        lanes: 1,
        hash_length: 32,
        mem_cost: 1024,
        time_cost: 1,
        secret: vec![],
    }
}

/// Exactly the floor: the cheapest settings a node can use and still re-hash.
pub fn floor_argon() -> ArgonDefaultServerSettings {
    ArgonDefaultServerSettings {
        lanes: ARGON_FLOOR_LANES,
        hash_length: 32,
        mem_cost: ARGON_FLOOR_MEM_COST,
        time_cost: ARGON_FLOOR_TIME_COST,
        secret: vec![],
    }
}

/// A legacy (Argon2) login to `cid` with `password`, as a client holding `client` makes it.
pub async fn login(mgr: &Manager, cid: u64, client: &ArgonSettings, password: &str) -> bool {
    let cnac = mgr.get_client_by_cid(cid).await.unwrap().unwrap();
    let creds = ProposedCredentials::new_connect(
        "Full Name",
        cnac.get_username(),
        SecBuffer::from(password),
        client.clone(),
    )
    .await
    .unwrap();
    mgr.verify_legacy_login(&cnac, creds).await.is_ok()
}

pub async fn manager(backend: BackendType, argon: ArgonDefaultServerSettings) -> Manager {
    Manager::new(backend, Some(argon), None, None)
        .await
        .unwrap()
}

/// A fresh toolset for `cid`: new key material, as a session's start installs.
pub fn toolset(cid: u64) -> Toolset<StackedRatchet> {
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
    Toolset::new(cid, bob.finish().unwrap())
}

fn crypto(cid: u64) -> PeerSessionCrypto<StackedRatchet> {
    PeerSessionCrypto::new(toolset(cid), false)
}

/// The address recorded with an account registered here; nothing binds or dials it.
fn an_address() -> ConnectionInfo {
    ConnectionInfo::new("127.0.0.1:12345").unwrap()
}

/// Registers `username` the way the server does, and returns its CID and the registration's
/// client half (the settings a client keeps to log in later).
pub async fn register(mgr: &Manager, username: &str, password: &str) -> (u64, ProposedCredentials) {
    let cid = mgr.get_persistence_handler().get_cid_by_username(username);
    let creds = ProposedCredentials::new_register("Full Name", username, SecBuffer::from(password))
        .await
        .unwrap();
    mgr.register_impersonal_hyperlan_client_network_account(
        an_address(),
        creds.clone(),
        crypto(cid),
    )
    .await
    .unwrap();
    (cid, creds)
}

/// Registers `username` the way a client does, as an account of this device.
pub async fn register_own(mgr: &Manager, username: &str) -> u64 {
    let cid = mgr.get_persistence_handler().get_cid_by_username(username);
    let creds =
        ProposedCredentials::new_register("Full Name", username, SecBuffer::from("password123"))
            .await
            .unwrap();
    mgr.register_personal_hyperlan_server(crypto(cid), creds, an_address())
        .await
        .unwrap();
    cid
}

/// A directory under the OS temp dir that no other test uses.
pub fn fresh_dir(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("{tag}_{}", uuid::Uuid::new_v4().as_u128()))
}

pub fn file_backend(dir: &std::path::Path) -> BackendType {
    BackendType::new(format!("file:{}/", dir.display())).unwrap()
}
