//! The future a caller awaits for one Argon2 computation. Native nodes run it on tokio's blocking
//! pool; wasm32 hands it to the host's [`ArgonExecutor`](super::executor::ArgonExecutor), so the
//! agent's event loop keeps serving other sessions while a sign-in hashes.

use super::argon_container::ArgonSettings;
use super::containers::ServerArgonContainer;
use super::executor::ArgonJob;
use citadel_io::tokio;
use citadel_types::crypto::SecBuffer;
use futures::Future;
use serde::{Deserialize, Serialize};
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::task::JoinError;
#[cfg(not(target_family = "wasm"))]
use tokio::task::JoinHandle;

// A wrapper that allows asynchronous hashing and verification
pub struct AsyncArgon {
    /// for access to the handle as required
    #[cfg(not(target_family = "wasm"))]
    pub task: JoinHandle<ArgonStatus>,
    /// wasm32 has no blocking pool: the job goes to the installed executor, which answers here.
    #[cfg(target_family = "wasm")]
    reply: tokio::sync::oneshot::Receiver<ArgonStatus>,
    /// What the job was, so an executor that drops it without answering fails the right way.
    #[cfg(target_family = "wasm")]
    is_verification: bool,
}

impl AsyncArgon {
    #[cfg(not(target_family = "wasm"))]
    fn run(job: ArgonJob) -> Self {
        Self {
            task: tokio::task::spawn_blocking(move || job.run()),
        }
    }

    #[cfg(target_family = "wasm")]
    fn run(job: ArgonJob) -> Self {
        let is_verification = job.is_verification();
        let (reply, receiver) = super::executor::ArgonReply::channel();
        super::executor::with_executor(|executor| executor.execute(job, reply));
        Self {
            reply: receiver,
            is_verification,
        }
    }

    pub fn hash(password: SecBuffer, settings: ArgonSettings) -> Self {
        Self::run(ArgonJob::hash(password, settings))
    }

    pub fn verify(proposed_password: SecBuffer, settings: ServerArgonContainer) -> Self {
        Self::run(ArgonJob::verify(proposed_password, settings))
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub enum ArgonStatus {
    HashSuccess(SecBuffer),
    HashFailed(String),
    VerificationSuccess,
    VerificationFailed(Option<String>),
}

impl Future for AsyncArgon {
    type Output = Result<ArgonStatus, JoinError>;

    #[cfg(not(target_family = "wasm"))]
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.task).poll(cx)
    }

    #[cfg(target_family = "wasm")]
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        const DROPPED: &str = "the Argon2 executor dropped the job without answering";
        let is_verification = self.is_verification;
        Pin::new(&mut self.reply).poll(cx).map(|answer| {
            Ok(answer.unwrap_or_else(|_| {
                if is_verification {
                    ArgonStatus::VerificationFailed(Some(DROPPED.to_string()))
                } else {
                    ArgonStatus::HashFailed(DROPPED.to_string())
                }
            }))
        })
    }
}
