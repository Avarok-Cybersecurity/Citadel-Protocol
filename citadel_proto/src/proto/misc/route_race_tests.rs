//! The race's truth table, over in-process dials whose outcome and timing each test chooses.
//! Time is paused, so a head start of seconds runs in microseconds and the order is exact.

use super::route_race::{race, Route};
use citadel_io::tokio;
use std::cell::Cell;
use std::io;
use std::rc::Rc;
use std::time::Duration;

const HEAD_START: Duration = Duration::from_secs(2);

/// A dial that settles after `after` with `outcome`, and records when it started.
async fn dial(
    started: Rc<Cell<Option<Duration>>>,
    t0: tokio::time::Instant,
    after: Duration,
    outcome: io::Result<&'static str>,
) -> io::Result<&'static str> {
    started.set(Some(t0.elapsed()));
    tokio::time::sleep(after).await;
    outcome
}

fn refused(what: &str) -> io::Result<&'static str> {
    Err(io::Error::new(
        io::ErrorKind::ConnectionRefused,
        what.to_string(),
    ))
}

struct Run {
    result: io::Result<(&'static str, Route)>,
    websocket_started: Option<Duration>,
    took: Duration,
}

async fn run(
    webtransport: (Duration, io::Result<&'static str>),
    websocket: (Duration, io::Result<&'static str>),
) -> Run {
    let t0 = tokio::time::Instant::now();
    let wt_started = Rc::new(Cell::new(None));
    let ws_started = Rc::new(Cell::new(None));
    let ws = ws_started.clone();
    let result = race(
        dial(wt_started, t0, webtransport.0, webtransport.1),
        move || dial(ws, t0, websocket.0, websocket.1),
        HEAD_START,
    )
    .await;
    Run {
        result,
        websocket_started: ws_started.get(),
        took: t0.elapsed(),
    }
}

const QUICK: Duration = Duration::from_millis(50);
const NEVER: Duration = Duration::from_secs(3600);

#[tokio::test(start_paused = true)]
async fn webtransport_that_connects_within_its_head_start_wins_and_no_websocket_is_dialled() {
    let run = run((QUICK, Ok("wt")), (QUICK, Ok("ws"))).await;
    assert_eq!(run.result.unwrap(), ("wt", Route::WebTransport));
    assert_eq!(run.websocket_started, None);
}

#[tokio::test(start_paused = true)]
async fn webtransport_that_hangs_gets_the_websocket_dialled_at_the_head_start() {
    let run = run((NEVER, Ok("wt")), (QUICK, Ok("ws"))).await;
    assert_eq!(run.result.unwrap(), ("ws", Route::WebSocket));
    assert_eq!(run.websocket_started, Some(HEAD_START));
    assert_eq!(run.took, HEAD_START + QUICK);
}

#[tokio::test(start_paused = true)]
async fn webtransport_that_fails_gets_the_websocket_dialled_at_once() {
    let run = run((QUICK, refused("udp blocked")), (QUICK, Ok("ws"))).await;
    assert_eq!(run.result.unwrap(), ("ws", Route::WebSocket));
    assert_eq!(run.websocket_started, Some(QUICK));
}

#[tokio::test(start_paused = true)]
async fn webtransport_that_connects_after_its_head_start_still_wins_if_first() {
    let late = HEAD_START + QUICK;
    let run = run((late, Ok("wt")), (Duration::from_secs(1), Ok("ws"))).await;
    assert_eq!(run.result.unwrap(), ("wt", Route::WebTransport));
    assert_eq!(
        run.websocket_started,
        Some(HEAD_START),
        "both were in flight"
    );
}

#[tokio::test(start_paused = true)]
async fn a_websocket_that_fails_during_the_race_leaves_webtransport_to_finish() {
    let run = run((HEAD_START * 2, Ok("wt")), (QUICK, refused("edge down"))).await;
    assert_eq!(run.result.unwrap(), ("wt", Route::WebTransport));
}

#[tokio::test(start_paused = true)]
async fn both_failing_is_one_error_naming_both() {
    let run = run((QUICK, refused("udp blocked")), (QUICK, refused("dns"))).await;
    let err = run.result.expect_err("both routes failed").to_string();
    assert!(err.contains("udp blocked") && err.contains("dns"), "{err}");
}

#[tokio::test(start_paused = true)]
async fn webtransport_that_fails_after_its_head_start_leaves_the_websocket_to_finish() {
    let wt_fails = HEAD_START + QUICK;
    let run = run(
        (wt_fails, refused("idle")),
        (Duration::from_secs(1), Ok("ws")),
    )
    .await;
    assert_eq!(run.result.unwrap(), ("ws", Route::WebSocket));
    assert_eq!(run.took, HEAD_START + Duration::from_secs(1));
}

#[tokio::test(start_paused = true)]
async fn both_failing_after_the_head_start_is_one_error_naming_both_whichever_fails_first() {
    let late = HEAD_START + QUICK;
    let later = HEAD_START + Duration::from_secs(1);
    let wt_first = run((late, refused("udp idle")), (later, refused("tls"))).await;
    let ws_first = run((later * 2, refused("udp idle")), (QUICK, refused("tls"))).await;
    for run in [wt_first, ws_first] {
        let err = run.result.expect_err("both routes failed").to_string();
        assert!(err.contains("udp idle") && err.contains("tls"), "{err}");
    }
}
