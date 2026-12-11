//! Two connections on a network and a clock made of nothing: what they send is carried here.

use std::net::SocketAddr;

use super::*;

const LATENCY: Duration = Duration::from_millis(20);

struct InFlight {
    at: Instant,
    to: usize,
    from: SocketAddr,
    bytes: Vec<u8>,
}

/// When the reliable channel is open at both ends, with `extra` added to the way of each
/// datagram, given its sender (0 offers, 1 answers) and contents.
fn opens_after(extra: impl Fn(usize, &[u8]) -> Duration) -> Duration {
    let addrs = ["10.0.0.1:1000", "10.0.0.2:2000"].map(|a| a.parse::<SocketAddr>().unwrap());
    let started = Instant::now();
    let mut ends =
        addrs.map(|addr| Connection::new(vec![Candidate::host(addr, "udp").unwrap()], started));
    let (offer, pending) = ends[0].offer(false).unwrap();
    let answer = ends[1].accept_offer(&offer, false).unwrap();
    ends[0].accept_answer(pending, &answer).unwrap();
    for end in [0, 1] {
        ends[end].add_remote(&[Candidate::host(addrs[1 - end], "udp").unwrap()]);
    }

    let (mut now, mut wakes) = (started, [started; 2]);
    let mut network: Vec<InFlight> = vec![];
    let mut open = [false; 2];
    while open != [true; 2] {
        for end in [0, 1] {
            wakes[end] = loop {
                match ends[end].poll().unwrap() {
                    Step::Send(sent) => network.push(InFlight {
                        at: now + LATENCY + extra(end, &sent.contents),
                        to: 1 - end,
                        from: sent.source,
                        bytes: sent.contents.to_vec(),
                    }),
                    Step::Opened(_) => open[end] = true,
                    Step::Wait(until) => break until,
                    Step::Message(..) => {}
                    Step::Closed(_) | Step::Ended => panic!("end {end} ended"),
                }
            };
        }
        network.sort_by_key(|datagram| datagram.at);
        let arrival = network.first().map(|datagram| datagram.at);
        let wake = wakes[0].min(wakes[1]);
        now = arrival.map_or(wake, |at| at.min(wake)).max(now);
        assert!(now - started < Duration::from_secs(10), "never opened");
        if arrival.is_some_and(|at| at <= now) {
            let InFlight {
                to, from, bytes, ..
            } = network.remove(0);
            let arrived = Arrived {
                from,
                to: addrs[to],
                bytes,
            };
            ends[to].receive(now, arrived);
        } else {
            for end in [0, 1].into_iter().filter(|end| wakes[*end] <= now) {
                ends[end].tick(now).unwrap();
            }
        }
    }
    now - started
}

fn is_stun_answer(bytes: &[u8]) -> bool {
    bytes.first() == Some(&1)
}

/// A browser or a node that repeats its first DTLS message does so after a second.
const ONE_REPEAT: Duration = Duration::from_millis(900);

/// The end that starts DTLS does so before the other's own check is answered.
#[test]
fn dtls_that_arrives_before_ice_has_found_the_peer_is_not_lost() {
    let even = opens_after(|_, _| Duration::ZERO);
    assert!(even < ONE_REPEAT, "{even:?}");
    let late = opens_after(|from, bytes| match from == 0 && is_stun_answer(bytes) {
        true => Duration::from_millis(60),
        false => Duration::ZERO,
    });
    assert!(late < ONE_REPEAT, "{late:?}");
}
