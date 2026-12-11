use std::cell::RefCell;

use citadel_io::tokio;
use citadel_io::tokio::time::{sleep, Instant};

use super::*;

fn server(url: &str) -> TurnServerCredential {
    TurnServerCredential::new(url, "u", "p", None).unwrap()
}

const LIST: [&str; 5] = [
    "turn:a:3478?transport=udp",
    "turn:b:3478?transport=udp",
    "turn:a:3478?transport=tcp",
    "turns:a:443?transport=tcp",
    "turns:b:443?transport=tcp",
];

fn tried(order: TransportOrder) -> Vec<String> {
    let servers = LIST.map(server);
    let refs: Vec<_> = servers.iter().collect();
    let out = interleaved(&refs, order);
    out.iter().map(|s| s.url.to_string()).collect()
}

#[test]
fn every_transport_is_tried_before_a_second_server_of_any() {
    let want = [LIST[0], LIST[3], LIST[2], LIST[1], LIST[4]];
    assert_eq!(tried(TransportOrder::UdpFirst), want);
    let want = [LIST[3], LIST[2], LIST[0], LIST[4], LIST[1]];
    assert_eq!(tried(TransportOrder::StreamFirst), want);
}

/// Runs attempts `(takes, succeeds)` and returns the outcome, how long it took, and when each
/// attempt started, in milliseconds.
async fn race(attempts: &[(u64, bool)]) -> (Option<io::Result<usize>>, u64, Vec<u64>) {
    let began = Instant::now();
    let at = || began.elapsed().as_millis() as u64;
    let starts = RefCell::new(Vec::new());
    let runs = attempts.iter().enumerate().map(|(i, (takes, succeeds))| {
        let (starts, at) = (&starts, &at);
        async move {
            starts.borrow_mut().push(at());
            sleep(Duration::from_millis(*takes)).await;
            match succeeds {
                true => Ok(i),
                false => Err(io::Error::other(i.to_string())),
            }
        }
    });
    let outcome = staggered(runs, Duration::from_millis(500)).await;
    let took = at();
    (outcome, took, starts.into_inner())
}

#[tokio::test(start_paused = true)]
async fn a_prompt_server_is_the_only_one_asked() {
    let (outcome, took, starts) = race(&[(100, true), (1, true)]).await;
    assert_eq!((outcome.unwrap().unwrap(), took, starts), (0, 100, vec![0]));
}

#[tokio::test(start_paused = true)]
async fn silent_servers_cost_one_stagger_each_not_their_timeout() {
    let silent = (15_500, false);
    let (outcome, took, starts) = race(&[silent, silent, (50, true)]).await;
    assert_eq!(outcome.unwrap().unwrap(), 2);
    assert_eq!((took, starts), (1_050, vec![0, 500, 1_000]));
}

#[tokio::test(start_paused = true)]
async fn a_failure_starts_the_next_at_once() {
    let (outcome, took, starts) = race(&[(10, false), (20, true)]).await;
    assert_eq!(outcome.unwrap().unwrap(), 1);
    assert_eq!((took, starts), (30, vec![0, 10]));
}

#[tokio::test(start_paused = true)]
async fn a_slow_server_still_wins_when_the_later_ones_fail() {
    let (outcome, took, _) = race(&[(900, true), (10, false)]).await;
    assert_eq!((outcome.unwrap().unwrap(), took), (0, 900));
}

#[tokio::test(start_paused = true)]
async fn when_all_fail_the_preferred_servers_failure_is_reported() {
    for attempts in [[(700, false), (10, false)], [(10, false), (700, false)]] {
        let (outcome, ..) = race(&attempts).await;
        assert_eq!(outcome.unwrap().unwrap_err().to_string(), "0");
    }
    assert!(race(&[]).await.0.is_none());
}
