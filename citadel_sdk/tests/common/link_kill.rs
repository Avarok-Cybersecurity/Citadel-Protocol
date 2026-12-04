//! A TCP proxy whose live links the test can end, as a tower handover or a dead Wi-Fi does, while
//! it keeps accepting new ones. [`KillableProxy::cut`] closes both ends; [`KillableProxy::vanish`]
//! drops the client's end and keeps the server's open, so the server sees nothing end.
//! [`KillableProxy::refuse`] makes it close every new link at once, as a server out of reach does.

use citadel_io::tokio;
use citadel_io::tokio::net::{TcpListener, TcpStream};
use citadel_io::tokio::sync::{watch, Notify};
use citadel_io::tokio::task::JoinSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use super::link_withhold::pump;
pub use super::link_withhold::Withhold;

/// The proxy's handle: how many links it accepted, and the switches that end the live ones.
#[derive(Clone)]
pub struct KillableProxy {
    pub addr: SocketAddr,
    links: Arc<Mutex<JoinSet<()>>>,
    vanishes: Arc<Mutex<Vec<Arc<Notify>>>>,
    accepted: watch::Receiver<usize>,
    refusing: Arc<AtomicBool>,
    /// A client frame to lose on its way to the server ([`Withhold::arm`]).
    pub withhold: Withhold,
}

impl KillableProxy {
    /// Forwards every connection to `upstream` both ways until it is ended.
    pub async fn start(upstream: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let links = Arc::new(Mutex::new(JoinSet::new()));
        let vanishes: Arc<Mutex<Vec<Arc<Notify>>>> = Arc::default();
        let (count, accepted) = watch::channel(0usize);
        let refusing: Arc<AtomicBool> = Arc::default();
        let withhold = Withhold::default();
        let (spawned, armed, refused) = (links.clone(), vanishes.clone(), refusing.clone());
        let held = withhold.clone();
        drop(tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                if refused.load(Ordering::SeqCst) {
                    drop(client);
                    continue;
                }
                let server = TcpStream::connect(upstream).await.unwrap();
                let vanish = Arc::new(Notify::new());
                armed.lock().unwrap().push(vanish.clone());
                count.send_modify(|n| *n += 1);
                let link = forward(client, server, vanish, held.clone());
                let _ = spawned.lock().unwrap().spawn(link);
            }
        }));
        Self {
            addr,
            links,
            vanishes,
            accepted,
            refusing,
            withhold,
        }
    }

    /// While `refuse` holds, every new link is closed as soon as it is accepted, and not counted.
    pub fn refuse(&self, refuse: bool) {
        self.refusing.store(refuse, Ordering::SeqCst);
    }

    /// Closes every live link at once, both ends.
    pub fn cut(&self) {
        self.links.lock().unwrap().abort_all();
    }

    /// Drops the client's end of every live link and leaves the server's open.
    pub fn vanish(&self) {
        for vanish in self.vanishes.lock().unwrap().drain(..) {
            vanish.notify_one();
        }
    }

    /// How many links the proxy has accepted so far.
    pub fn count(&self) -> usize {
        *self.accepted.borrow()
    }

    /// Waits until the proxy has accepted `n` links in all.
    pub async fn accepted(&self, n: usize) {
        let mut accepted = self.accepted.clone();
        accepted.wait_for(|count| *count >= n).await.unwrap();
    }
}

/// Forwards one link both ways until it ends or vanishes. A link accepted while a frame is armed
/// to be withheld reads the client's frames one at a time; any other is copied untouched.
async fn forward(
    mut client: TcpStream,
    mut server: TcpStream,
    vanish: Arc<Notify>,
    held: Withhold,
) {
    if !held.is_armed() {
        tokio::select! {
            _ = tokio::io::copy_bidirectional(&mut client, &mut server) => {}
            () = vanish.notified() => std::mem::forget(server),
        }
        return;
    }
    let (mut client_rx, mut client_tx) = client.into_split();
    let (mut server_rx, mut server_tx) = server.into_split();
    tokio::select! {
        () = pump(&mut client_rx, &mut server_tx, held) => {}
        _ = tokio::io::copy(&mut server_rx, &mut client_tx) => {}
        () = vanish.notified() => std::mem::forget((server_rx, server_tx)),
    }
}
