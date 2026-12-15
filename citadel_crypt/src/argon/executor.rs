//! Where Argon2 runs.
//!
//! A native node hashes on tokio's blocking pool. A wasm32 host has no threads, and a hash at
//! the shipped cost takes about half a second there (seconds on a phone), so a host that runs
//! other sessions on the same event loop installs an [`ArgonExecutor`] that computes the job
//! elsewhere: a dedicated Web Worker, typically. The job crosses that boundary as bytes
//! ([`ArgonJob::to_bytes`]); the worker computes it with [`ArgonJob::run_encoded`], the same
//! code every other path runs, so stored hashes are byte-identical whoever computes them.
//!
//! A wasm32 host that installs no executor hashes inline on the calling thread, through
//! [`InlineArgonExecutor`]: that is the SDK's own wasm tests and a host with nothing else on its
//! loop. It is a named, documented choice, not a hidden one; [`argon_executor_installed`] says
//! which a host got.

use super::argon_container::ArgonSettings;
use super::async_argon::ArgonStatus;
use super::containers::ServerArgonContainer;
use crate::misc::CryptError;
use citadel_io::tokio::sync::oneshot;
use citadel_types::crypto::SecBuffer;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize)]
enum ArgonOperation {
    Hash,
    Verify { stored: SecBuffer },
}

/// One self-contained Argon2 computation: the password, the settings and what to do.
#[derive(Serialize, Deserialize)]
pub struct ArgonJob {
    password: SecBuffer,
    settings: ArgonSettings,
    operation: ArgonOperation,
}

impl ArgonJob {
    pub(crate) fn hash(password: SecBuffer, settings: ArgonSettings) -> Self {
        Self {
            password,
            settings,
            operation: ArgonOperation::Hash,
        }
    }

    pub(crate) fn verify(password: SecBuffer, container: ServerArgonContainer) -> Self {
        Self {
            password,
            settings: container.settings,
            operation: ArgonOperation::Verify {
                stored: container.hashed_password,
            },
        }
    }

    #[cfg(target_family = "wasm")]
    pub(crate) fn is_verification(&self) -> bool {
        matches!(self.operation, ArgonOperation::Verify { .. })
    }

    /// Computes the job on the calling thread. Every executor ends here.
    pub fn run(self) -> ArgonStatus {
        let config = self.settings.as_argon_config();
        let salt = self.settings.salt.as_slice();
        match &self.operation {
            ArgonOperation::Hash => match argon2::hash_raw(self.password.as_ref(), salt, &config) {
                Ok(hashed) => ArgonStatus::HashSuccess(SecBuffer::from(hashed)),
                Err(err) => ArgonStatus::HashFailed(err.to_string()),
            },
            ArgonOperation::Verify { stored } => {
                match argon2::verify_raw(self.password.as_ref(), salt, stored.as_ref(), &config) {
                    Ok(true) => ArgonStatus::VerificationSuccess,
                    Ok(false) => ArgonStatus::VerificationFailed(None),
                    Err(err) => ArgonStatus::VerificationFailed(Some(err.to_string())),
                }
            }
        }
    }

    /// The job as bytes for another thread or Worker. They hold the password: they are wiped on
    /// drop, and a host that copies them (into a transferred buffer) must wipe its copy.
    pub fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>, CryptError> {
        bincode::serialize(self)
            .map(Zeroizing::new)
            .map_err(|err| CryptError::internal(format!("encoding an Argon2 job: {err}")))
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptError> {
        citadel_io::decode::deserialize(bytes)
            .map_err(|err| CryptError::invalid_request(format!("decoding an Argon2 job: {err}")))
    }

    /// The worker side in one call: decode a job, compute it, encode the answer.
    pub fn run_encoded(job: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptError> {
        let status = Self::from_bytes(job)?.run();
        bincode::serialize(&status)
            .map(Zeroizing::new)
            .map_err(|err| CryptError::internal(format!("encoding an Argon2 answer: {err}")))
    }
}

/// Where an executor delivers the answer to one job. Dropping it unanswered fails the job.
pub struct ArgonReply(oneshot::Sender<ArgonStatus>);

impl ArgonReply {
    #[cfg(target_family = "wasm")]
    pub(crate) fn channel() -> (Self, oneshot::Receiver<ArgonStatus>) {
        let (sender, receiver) = oneshot::channel();
        (Self(sender), receiver)
    }

    /// Delivers the answer. A caller that stopped waiting (its sign-in was cancelled) has
    /// nobody to read it, and the answer is dropped, wiping any hash it carries.
    pub fn send(self, status: ArgonStatus) {
        drop(self.0.send(status));
    }

    /// Delivers an answer encoded by [`ArgonJob::run_encoded`].
    pub fn send_encoded(self, answer: &[u8]) -> Result<(), CryptError> {
        let status: ArgonStatus = citadel_io::decode::deserialize(answer).map_err(|err| {
            CryptError::invalid_request(format!("decoding an Argon2 answer: {err}"))
        })?;
        self.send(status);
        Ok(())
    }
}

/// Runs Argon2 jobs for a wasm32 host. `execute` must not block: it starts the work and answers
/// through `reply` later (or at once, as [`InlineArgonExecutor`] does).
pub trait ArgonExecutor {
    fn execute(&self, job: ArgonJob, reply: ArgonReply);
}

/// Computes each job on the calling thread, blocking it for the whole hash.
pub struct InlineArgonExecutor;

impl ArgonExecutor for InlineArgonExecutor {
    fn execute(&self, job: ArgonJob, reply: ArgonReply) {
        reply.send(job.run());
    }
}

#[cfg(target_family = "wasm")]
mod installed {
    use super::{ArgonExecutor, InlineArgonExecutor};
    use crate::misc::CryptError;
    use std::cell::OnceCell;
    use std::rc::Rc;

    thread_local! {
        static EXECUTOR: OnceCell<Rc<dyn ArgonExecutor>> = const { OnceCell::new() };
    }

    /// Installs this thread's executor, once, before the first sign-in.
    pub fn install_argon_executor(executor: Rc<dyn ArgonExecutor>) -> Result<(), CryptError> {
        EXECUTOR.with(|cell| {
            cell.set(executor)
                .map_err(|_| CryptError::invalid_request("an Argon2 executor is already installed"))
        })
    }

    /// Whether a host executor is installed; without one, jobs run inline.
    pub fn argon_executor_installed() -> bool {
        EXECUTOR.with(|cell| cell.get().is_some())
    }

    pub(crate) fn with_executor(work: impl FnOnce(&dyn ArgonExecutor)) {
        let executor = EXECUTOR.with(|cell| cell.get().cloned());
        match executor {
            Some(executor) => work(executor.as_ref()),
            None => work(&InlineArgonExecutor),
        }
    }
}

#[cfg(target_family = "wasm")]
pub(crate) use installed::with_executor;
#[cfg(target_family = "wasm")]
pub use installed::{argon_executor_installed, install_argon_executor};
