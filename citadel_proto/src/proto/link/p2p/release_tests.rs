use super::*;
use crate::proto::peer::p2p_path::P2pRoute;
use citadel_io::tokio;
use netbeam::sync::test_utils::create_streams_with_addrs;
use std::sync::atomic::{AtomicUsize, Ordering};

const TURN: P2pRoute = P2pRoute::Turn {
    relayed_both: false,
};
const BOUND: Duration = Duration::from_secs(10);

/// One end of the pair: its path cell, and how many times it cut its route.
struct End {
    cell: P2pPathCell,
    cuts: Arc<AtomicUsize>,
}

fn end(route: Option<P2pRoute>) -> End {
    let cell = P2pPathCell::server_relayed();
    if let Some(route) = route {
        cell.set(route);
    }
    End {
        cell,
        cuts: Arc::new(AtomicUsize::new(0)),
    }
}

fn carry(app: NetworkEndpoint, end: &End) -> tokio::task::JoinHandle<()> {
    let (cell, cuts) = (end.cell.clone(), end.cuts.clone());
    tokio::spawn(async move {
        // As production's cut does: the connection moves to the server relay.
        let moved = cell.clone();
        let cut = move || {
            cuts.fetch_add(1, Ordering::SeqCst);
            moved.fall_back_to_server_relay();
        };
        match carry_releases(app, cell, cut).await {}
    })
}

async fn until(what: &str, done: impl Fn() -> bool) {
    tokio::time::timeout(BOUND, async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what} within {BOUND:?}"));
}

#[tokio::test]
async fn a_release_asked_at_one_end_cuts_the_turn_route_at_both() {
    let (a_app, b_app) = create_streams_with_addrs().await;
    let (a, b) = (end(Some(TURN)), end(Some(TURN)));
    let tasks = [carry(a_app, &a), carry(b_app, &b)];
    a.cell.release_slot().request();
    until("both ends cut", || {
        a.cuts.load(Ordering::SeqCst) == 1 && b.cuts.load(Ordering::SeqCst) == 1
    })
    .await;
    for cell in [&a.cell, &b.cell] {
        assert!(
            !cell.status().upgrading,
            "each end stays on the server relay"
        );
    }
    tasks.iter().for_each(|t| t.abort());
}

#[tokio::test]
async fn an_end_whose_route_is_not_on_turn_cuts_nothing() {
    let (a_app, b_app) = create_streams_with_addrs().await;
    let (a, b) = (end(Some(TURN)), end(Some(P2pRoute::Direct)));
    let tasks = [carry(a_app, &a), carry(b_app, &b)];
    a.cell.release_slot().request();
    until("the TURN end cuts", || a.cuts.load(Ordering::SeqCst) == 1).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(b.cuts.load(Ordering::SeqCst), 0, "a direct route is kept");
    assert!(
        !b.cell.release_slot().take(),
        "and no request is left for it"
    );
    tasks.iter().for_each(|t| t.abort());
}

#[tokio::test]
async fn a_peer_that_never_takes_part_is_released_alone_after_the_wait() {
    let (a_app, _older_peer) = create_streams_with_addrs().await;
    let a = end(Some(TURN));
    let task = carry(a_app, &a);
    a.cell.release_slot().request();
    tokio::time::sleep(PEER_RELEASE_WAIT - Duration::from_secs(1)).await;
    assert_eq!(
        a.cuts.load(Ordering::SeqCst),
        0,
        "still waiting for the peer"
    );
    tokio::time::sleep(Duration::from_secs(2)).await;
    until("released alone", || a.cuts.load(Ordering::SeqCst) == 1).await;
    task.abort();
}

#[tokio::test]
async fn a_failed_endpoint_cuts_nothing_and_never_returns() {
    let (a_app, b_app) = create_streams_with_addrs().await;
    drop(b_app);
    let a = end(Some(TURN));
    let task = carry(a_app, &a);
    a.cell.release_slot().request();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!task.is_finished(), "carry_releases never returns");
    assert_eq!(a.cuts.load(Ordering::SeqCst), 0);
    task.abort();
}
