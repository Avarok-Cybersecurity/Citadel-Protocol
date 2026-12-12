use super::*;
use citadel_io::tokio;
use std::sync::Mutex;

/// An end whose route and datagram channel are what a test says; nothing else is asked of it.
struct Scripted {
    route: Mutex<Option<io::Result<RtcRoute>>>,
    datagrams: Mutex<Option<io::Result<()>>>,
}

fn scripted(route: Option<io::Result<RtcRoute>>, datagrams: Option<io::Result<()>>) -> Scripted {
    Scripted {
        route: Mutex::new(route),
        datagrams: Mutex::new(datagrams),
    }
}

fn unused<T>() -> io::Result<T> {
    Err(io::Error::other("not part of this test"))
}

impl WebRtcEnd for Scripted {
    type Stream = tokio::io::DuplexStream;

    async fn create_offer(&mut self) -> io::Result<SessionDescription> {
        unused()
    }
    async fn accept_offer(&mut self, _: SessionDescription) -> io::Result<SessionDescription> {
        unused()
    }
    async fn apply_answer(&mut self, _: SessionDescription) -> io::Result<()> {
        unused()
    }
    async fn open_stream(&mut self) -> io::Result<Self::Stream> {
        unused()
    }
    async fn open_datagrams(
        &mut self,
    ) -> io::Result<crate::proto::misc::udp_internal_interface::UdpSplittableTypes> {
        let outcome = self.datagrams.lock().unwrap().take();
        match outcome {
            Some(Err(err)) => Err(err),
            // Pending for ever: the timeout is what is tested.
            None => std::future::pending().await,
            Some(Ok(())) => unused(),
        }
    }
    async fn route(&mut self) -> io::Result<RtcRoute> {
        let route = self.route.lock().unwrap().take();
        route.unwrap_or_else(unused)
    }
}

const RELAY_ONLY: bool = true;
const ANY: bool = false;

#[tokio::test]
async fn the_route_is_reported_as_the_end_found_it() {
    let relayed = Ok(RtcRoute::Relayed { both: true });
    let got = route(&mut scripted(Some(relayed), None), RELAY_ONLY).await;
    assert_eq!(got.unwrap(), P2pRoute::Turn { relayed_both: true });
    let got = route(&mut scripted(Some(Ok(RtcRoute::Direct)), None), ANY).await;
    assert_eq!(got.unwrap(), P2pRoute::Direct);
}

#[tokio::test]
async fn a_direct_route_is_refused_when_only_a_relay_was_allowed() {
    let got = route(&mut scripted(Some(Ok(RtcRoute::Direct)), None), RELAY_ONLY).await;
    assert_eq!(got.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
}

#[tokio::test]
async fn an_unknown_route_is_reported_as_what_the_attempt_allowed() {
    let unknown = || Some(Err(io::Error::other("no stats")));
    let got = route(&mut scripted(unknown(), None), RELAY_ONLY).await;
    assert_eq!(
        got.unwrap(),
        P2pRoute::Turn {
            relayed_both: false
        }
    );
    let got = route(&mut scripted(unknown(), None), ANY).await;
    assert_eq!(got.unwrap(), P2pRoute::Direct);
}

#[tokio::test]
async fn a_datagram_channel_that_fails_leaves_the_path_without_one() {
    let failed = Some(Err(io::Error::other("refused")));
    assert!(open_datagrams(&mut scripted(None, failed)).await.is_none());
}

#[tokio::test(start_paused = true)]
async fn a_datagram_channel_that_never_opens_is_given_up_at_the_timeout() {
    let mut end = scripted(None, None);
    let started = tokio::time::Instant::now();
    assert!(open_datagrams(&mut end).await.is_none());
    assert_eq!(started.elapsed(), DATAGRAM_CHANNEL_TIMEOUT);
}

#[test]
fn out_of_turn_names_what_the_peer_sent() {
    let err = out_of_turn("an answer to no offer");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("an answer to no offer"));
}
