//! The client-to-server half of a [`super::link_kill::KillableProxy`] link that can lose one
//! frame of the primary stream on purpose, as a link dying mid-write does: the frame left the
//! client and never reached the server. The stream's frames are a big-endian `u32` length, then
//! the body; with the header obfuscator off (as the localhost tests run), a body begins with its
//! header's `cmd_primary` and `cmd_aux`.

use citadel_io::tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use citadel_io::tokio::sync::watch;
use std::sync::{Arc, Mutex};

const LEN_PREFIX: usize = 4;

/// The one frame to withhold, by its header's first two bytes, and whether it has been.
#[derive(Clone)]
pub struct Withhold {
    target: Arc<Mutex<Option<[u8; 2]>>>,
    withheld: watch::Sender<usize>,
}

impl Default for Withhold {
    fn default() -> Self {
        Self {
            target: Arc::default(),
            withheld: watch::channel(0).0,
        }
    }
}

impl Withhold {
    /// Withholds the next client frame whose header starts `cmd_primary`, `cmd_aux`.
    pub fn arm(&self, cmd_primary: u8, cmd_aux: u8) {
        *self.target.lock().unwrap() = Some([cmd_primary, cmd_aux]);
    }

    /// Waits until a frame has been withheld.
    pub async fn withheld(&self) {
        let mut withheld = self.withheld.subscribe();
        withheld.wait_for(|n| *n > 0).await.unwrap();
    }

    /// Whether a frame is armed to be withheld and has not been yet.
    pub fn is_armed(&self) -> bool {
        self.target.lock().unwrap().is_some()
    }

    /// Whether `body` is the armed frame; if so it is disarmed and counted.
    fn takes(&self, body: &[u8]) -> bool {
        let mut target = self.target.lock().unwrap();
        if target.is_some_and(|header| body.starts_with(&header)) {
            *target = None;
            self.withheld.send_modify(|n| *n += 1);
            return true;
        }
        false
    }
}

/// Copies `from` to `to`, frame by frame while a frame is armed to be withheld, then byte for
/// byte. Ends when either side does.
pub async fn pump<Rd, Wr>(mut from: Rd, mut to: Wr, withhold: Withhold)
where
    Rd: AsyncRead + Unpin,
    Wr: AsyncWrite + Unpin,
{
    let mut pending = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];
    while withhold.is_armed() {
        let Ok(read) = from.read(&mut chunk).await else {
            return;
        };
        if read == 0 {
            return;
        }
        pending.extend_from_slice(&chunk[..read]);
        while let Some(frame) = next_frame(&mut pending) {
            if withhold.takes(&frame[LEN_PREFIX..]) {
                continue;
            }
            if to.write_all(&frame).await.is_err() {
                return;
            }
        }
    }
    if to.write_all(&pending).await.is_err() {
        return;
    }
    let _ = citadel_io::tokio::io::copy(&mut from, &mut to).await;
}

/// The next whole frame, prefix included, taken off the front of `pending`.
fn next_frame(pending: &mut Vec<u8>) -> Option<Vec<u8>> {
    let prefix: [u8; LEN_PREFIX] = pending.get(..LEN_PREFIX)?.try_into().ok()?;
    let total = LEN_PREFIX + u32::from_be_bytes(prefix) as usize;
    (pending.len() >= total).then(|| pending.drain(..total).collect())
}
