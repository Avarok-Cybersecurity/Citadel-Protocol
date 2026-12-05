//! The client-to-server half of a [`super::link_kill::KillableProxy`] link that can die at a
//! chosen frame of the primary stream, as a link dying mid-write does: that frame and every one
//! after it left the client and never reached the server. A link loses a suffix of what was
//! written, never a frame in the middle, so nothing after the lost frame gets through either. The stream's frames are a big-endian `u32` length, then
//! the body; with the header obfuscator off (as the localhost tests run), a body begins with its
//! header's `cmd_primary` and `cmd_aux`.

use citadel_io::tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use citadel_io::tokio::sync::watch;
use std::sync::{Arc, Mutex};

const LEN_PREFIX: usize = 4;

/// The frame a link dies at, by its header's first two bytes, and how many frames with that
/// header the dead link lost.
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
    /// The link dies at the next client frame whose header starts `cmd_primary`, `cmd_aux`.
    pub fn arm(&self, cmd_primary: u8, cmd_aux: u8) {
        *self.target.lock().unwrap() = Some([cmd_primary, cmd_aux]);
    }

    /// Waits until a link died at its target.
    pub async fn withheld(&self) {
        self.withheld_at_least(1).await;
    }

    /// Waits until `n` frames with the target's header were lost.
    pub async fn withheld_at_least(&self, n: usize) {
        let mut withheld = self.withheld.subscribe();
        withheld.wait_for(|lost| *lost >= n).await.unwrap();
    }

    /// Whether a link is armed to die and has not yet.
    pub fn is_armed(&self) -> bool {
        self.target.lock().unwrap().is_some()
    }

    /// The header `body` kills the link at, if it is the armed frame; it is disarmed.
    fn kills(&self, body: &[u8]) -> Option<[u8; 2]> {
        let mut target = self.target.lock().unwrap();
        target
            .is_some_and(|header| body.starts_with(&header))
            .then(|| target.take())
            .flatten()
    }

    fn lost(&self) {
        self.withheld.send_modify(|n| *n += 1);
    }
}

/// Copies `from` to `to` frame by frame while armed; once the armed frame passes, this link
/// forwards nothing more, and counts the frames with its header that it loses. A link never armed
/// is copied byte for byte. Ends when either side does.
pub async fn pump<Rd, Wr>(mut from: Rd, mut to: Wr, withhold: Withhold)
where
    Rd: AsyncRead + Unpin,
    Wr: AsyncWrite + Unpin,
{
    let mut pending = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];
    let mut dead: Option<[u8; 2]> = None;
    while dead.is_some() || withhold.is_armed() {
        let Ok(read) = from.read(&mut chunk).await else {
            return;
        };
        if read == 0 {
            return;
        }
        pending.extend_from_slice(&chunk[..read]);
        while let Some(frame) = next_frame(&mut pending) {
            let body = &frame[LEN_PREFIX..];
            if dead.is_none() {
                dead = withhold.kills(body);
            }
            match dead {
                Some(header) if body.starts_with(&header) => withhold.lost(),
                Some(_) => {}
                None => {
                    if to.write_all(&frame).await.is_err() {
                        return;
                    }
                }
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
