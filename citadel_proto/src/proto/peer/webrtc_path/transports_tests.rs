use super::*;

const NATIVE: DirectTransports = DirectTransports::ALL;
const BROWSER: DirectTransports = DirectTransports::WEBRTC;

fn webrtc(proof: PeerProof, files_on_relay: bool) -> PathTransport {
    PathTransport::WebRtc {
        proof,
        files_on_relay,
    }
}

#[test]
fn both_ends_choose_the_same_transport() {
    for (a, b, expected) in [
        (NATIVE, NATIVE, PathTransport::Quic),
        (NATIVE, BROWSER, webrtc(PeerProof::Certificates, true)),
        (BROWSER, BROWSER, webrtc(PeerProof::Certificates, false)),
        (DirectTransports::QUIC, BROWSER, PathTransport::Nothing),
    ] {
        assert_eq!(choose(a, Some(b)), expected, "{a:?} with {b:?}");
        assert_eq!(choose(b, Some(a)), expected, "{b:?} with {a:?}");
    }
}

#[test]
fn a_peer_that_predates_the_exchange_is_met_as_before() {
    assert_eq!(choose(NATIVE, None), PathTransport::Quic);
    assert_eq!(
        choose(BROWSER, None),
        webrtc(PeerProof::PredatesCertificates, false)
    );
}

#[test]
fn a_transport_this_version_does_not_know_is_ignored() {
    let newer = DirectTransports(u8::MAX);
    assert_eq!(choose(NATIVE, Some(newer)), PathTransport::Quic);
}
