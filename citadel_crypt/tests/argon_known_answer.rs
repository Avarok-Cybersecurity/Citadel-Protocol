//! Known answers for Argon2id at the shipped cost. A stored password hash outlives the binary
//! that made it, so every path that computes one (native blocking pool, the inline wasm path,
//! a host-installed executor such as a Web Worker) must yield these exact bytes. The expected
//! values were computed by the code as it stood before the executor seam existed.
//!
//! On wasm the same answers are checked twice: inline (no executor installed), then through an
//! installed executor that moves each job across a byte boundary the way a Web Worker does, and
//! that must leave the caller's future pending until the "worker" answers.
//!
//! Native: `cargo test -p citadel_crypt --test argon_known_answer`.
//! wasm:   `cargo test --target wasm32-unknown-unknown --release --no-default-features
//!          --test argon_known_answer` with wasm-bindgen-test-runner as the runner.
#![cfg(not(feature = "skip-argon-tests"))]

use citadel_crypt::argon::argon_container::{
    ArgonDefaultServerSettings, ArgonSettings, ArgonStatus, AsyncArgon, ServerArgonContainer,
};
use citadel_types::crypto::SecBuffer;
#[cfg(target_family = "wasm")]
use wasm_bindgen_test::wasm_bindgen_test;

const PASSWORD: &str = "correct horse battery staple";
const AD: &[u8] = b"citadel-argon-kat";
/// The shipped cost (`ArgonDefaultServerSettings::default()`): 8 lanes, 64 MiB, 10 passes.
const LANES: u32 = 8;
const HASH_LENGTH: u32 = 32;
const MEM_COST: u32 = 64 * 1024;
const TIME_COST: u32 = 10;

const NO_SECRET_HASH: &str = "c81fe88981fcdd894497dac118bb82ebd169b705bcaebc95d11ba3f81181d875";
const SECRET_HASH: &str = "8df48ddf0cf173988a68864653291804e2bcd4094cddfa42db26646d0f797252";

fn salt() -> Vec<u8> {
    (0u8..16).collect()
}

fn settings(secret: Vec<u8>) -> ArgonSettings {
    ArgonSettings::new(
        AD.to_vec(),
        salt(),
        LANES,
        HASH_LENGTH,
        MEM_COST,
        TIME_COST,
        secret,
    )
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(not(target_family = "wasm"))]
async fn settle(job: AsyncArgon) -> ArgonStatus {
    job.await.expect("argon task")
}

#[cfg(target_family = "wasm")]
async fn settle(job: AsyncArgon) -> ArgonStatus {
    if citadel_crypt::argon::executor::argon_executor_installed() {
        worker::settle(job).await
    } else {
        job.await.expect("argon task")
    }
}

async fn hash(settings: ArgonSettings) -> SecBuffer {
    match settle(AsyncArgon::hash(SecBuffer::from(PASSWORD), settings)).await {
        ArgonStatus::HashSuccess(hashed) => hashed,
        other => panic!("hash failed: {other:?}"),
    }
}

async fn known_answers() {
    let plain = hash(settings(vec![])).await;
    assert_eq!(hex(plain.as_ref()), NO_SECRET_HASH, "no-secret KAT");
    let keyed = hash(settings(vec![0xA5; 32])).await;
    assert_eq!(hex(keyed.as_ref()), SECRET_HASH, "secret KAT");

    let container = ServerArgonContainer::new(settings(vec![]), plain);
    match settle(AsyncArgon::verify(
        SecBuffer::from(PASSWORD),
        container.clone(),
    ))
    .await
    {
        ArgonStatus::VerificationSuccess => {}
        other => panic!("the KAT hash must verify: {other:?}"),
    }
    match settle(AsyncArgon::verify(SecBuffer::from("wrong"), container)).await {
        ArgonStatus::VerificationFailed(None) => {}
        other => panic!("a wrong password must fail verification: {other:?}"),
    }
}

/// The shipped profile must never fall below the cost these answers were computed at.
fn shipped_cost_is_not_lowered() {
    let shipped = ArgonDefaultServerSettings::default();
    assert!(shipped.lanes >= LANES, "lanes lowered: {}", shipped.lanes);
    assert!(
        shipped.mem_cost >= MEM_COST,
        "memory lowered: {}",
        shipped.mem_cost
    );
    assert!(
        shipped.time_cost >= TIME_COST,
        "passes lowered: {}",
        shipped.time_cost
    );
    assert!(shipped.hash_length >= HASH_LENGTH);
    assert!(ArgonSettings::default().meets_floor());
}

#[cfg(not(target_family = "wasm"))]
use citadel_io::tokio;

#[cfg(not(target_family = "wasm"))]
#[tokio::test]
async fn argon_known_answers_native() {
    shipped_cost_is_not_lowered();
    known_answers().await;
}

#[cfg(target_family = "wasm")]
#[wasm_bindgen_test]
async fn argon_known_answers_wasm() {
    use citadel_crypt::argon::executor::{argon_executor_installed, install_argon_executor};
    shipped_cost_is_not_lowered();
    assert!(!argon_executor_installed());
    known_answers().await;
    install_argon_executor(std::rc::Rc::new(worker::QueuedWorker)).expect("install once");
    assert!(install_argon_executor(std::rc::Rc::new(worker::QueuedWorker)).is_err());
    known_answers().await;
}

/// A stand-in Web Worker: each job crosses as bytes, waits in a queue, and is answered only
/// when the test drains it, after checking the caller's future did not finish on its own.
#[cfg(target_family = "wasm")]
mod worker {
    use citadel_crypt::argon::argon_container::{ArgonStatus, AsyncArgon};
    use citadel_crypt::argon::executor::{ArgonExecutor, ArgonJob, ArgonReply};
    use std::cell::RefCell;
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Waker};
    use zeroize::Zeroizing;

    thread_local! {
        static QUEUE: RefCell<Vec<(Zeroizing<Vec<u8>>, ArgonReply)>> = const { RefCell::new(Vec::new()) };
    }

    pub struct QueuedWorker;

    impl ArgonExecutor for QueuedWorker {
        fn execute(&self, job: ArgonJob, reply: ArgonReply) {
            let bytes = job.to_bytes().expect("encode job");
            QUEUE.with(|queue| queue.borrow_mut().push((bytes, reply)));
        }
    }

    pub async fn settle(mut job: AsyncArgon) -> ArgonStatus {
        let mut cx = Context::from_waker(Waker::noop());
        assert!(
            Pin::new(&mut job).poll(&mut cx).is_pending(),
            "the hash must not run on the caller's loop"
        );
        let queued = QUEUE.with(|queue| std::mem::take(&mut *queue.borrow_mut()));
        assert_eq!(queued.len(), 1);
        for (bytes, reply) in queued {
            let answer = ArgonJob::run_encoded(&bytes).expect("worker computes");
            reply.send_encoded(&answer).expect("decode answer");
        }
        job.await.expect("argon task")
    }
}
