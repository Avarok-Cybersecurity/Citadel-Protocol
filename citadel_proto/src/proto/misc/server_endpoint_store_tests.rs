//! Which URL a credentialed connect dials: natively what the account registered to; in a
//! browser that, or the server's advertised URL, and a typed refusal for an account with neither.

use super::choose;
use citadel_io::{ErrorCode, WebSocketEndpoint};

const CID: u64 = 7;

fn addr() -> std::net::SocketAddr {
    "127.0.0.1:25661".parse().unwrap()
}

fn url(s: &str) -> Option<WebSocketEndpoint> {
    Some(WebSocketEndpoint::parse(s).unwrap())
}

#[test]
fn a_native_node_dials_what_the_account_registered_to_and_never_the_advertised_url() {
    assert_eq!(
        choose(false, CID, addr(), None, url("ws://127.0.0.1:25662/")).unwrap(),
        None
    );
    let registered = url("ws://127.0.0.1:25662/");
    assert_eq!(
        choose(false, CID, addr(), registered.clone(), None).unwrap(),
        registered
    );
}

#[test]
fn a_browser_dials_the_registered_url_then_the_advertised_one() {
    let registered = url("ws://10.0.0.1:1/");
    let advertised = url("ws://10.0.0.2:2/");
    assert_eq!(
        choose(true, CID, addr(), registered.clone(), advertised.clone()).unwrap(),
        registered
    );
    assert_eq!(
        choose(true, CID, addr(), None, advertised.clone()).unwrap(),
        advertised
    );
}

#[test]
fn a_browser_refuses_an_account_made_over_tcp_whose_server_named_no_url() {
    let refused = choose(true, CID, addr(), None, None).unwrap_err();
    assert_eq!(refused.code(), ErrorCode::NoWebEndpoint);
    assert!(refused.to_string().contains("127.0.0.1:25661"), "{refused}");
}

mod wire {
    use crate::proto::packet_crafter::do_connect::DoConnectFinalStatusPacket;
    use citadel_user::external_services::ServicesObject;
    use citadel_user::serialization::SyncIO;
    use citadel_user::wire_compat::ok_or_default;
    use serde::{Deserialize, Serialize};

    /// A connect SUCCESS as sent before servers named a browser URL.
    #[derive(Serialize, Deserialize)]
    struct FinalStatusBeforeWebEndpoint<'a> {
        mailbox: Option<crate::proto::peer::peer_layer::MailboxTransfer>,
        peers: Vec<citadel_types::user::MutualPeer>,
        post_login_object: ServicesObject,
        #[serde(borrow)]
        message: &'a [u8],
        resume_token: Option<crate::proto::session_resume::ResumeToken>,
        #[serde(deserialize_with = "ok_or_default", default)]
        admission_challenge: Option<citadel_user::auth::pq::admission::AdmissionChallenge>,
        #[serde(deserialize_with = "ok_or_default", default)]
        path_policy: Option<citadel_types::proto::PathPolicy>,
        #[serde(deserialize_with = "ok_or_default", default)]
        resume_grant: Option<citadel_user::auth::pq::resume::ResumeGrant>,
        #[serde(deserialize_with = "ok_or_default", default)]
        code: Option<u16>,
    }

    fn current(web_endpoint: Option<String>) -> Vec<u8> {
        DoConnectFinalStatusPacket {
            mailbox: None,
            peers: Vec::new(),
            post_login_object: ServicesObject::default(),
            message: b"welcome",
            resume_token: None,
            admission_challenge: None,
            path_policy: None,
            resume_grant: None,
            code: None,
            web_endpoint,
        }
        .serialize_to_vector()
        .unwrap()
    }

    #[test]
    fn a_success_carries_the_browser_url_and_reads_in_both_directions() {
        let url = "ws://127.0.0.1:25662/".to_string();
        let bytes = current(Some(url.clone()));
        let here = DoConnectFinalStatusPacket::deserialize_from_vector(&bytes).unwrap();
        assert_eq!(here.web_endpoint, Some(url));
        let older_client = FinalStatusBeforeWebEndpoint::deserialize_from_vector(&bytes).unwrap();
        assert_eq!(older_client.message, b"welcome");

        let from_older_server =
            FinalStatusBeforeWebEndpoint::deserialize_from_vector(&current(None))
                .unwrap()
                .serialize_to_vector()
                .unwrap();
        let read = DoConnectFinalStatusPacket::deserialize_from_vector(&from_older_server).unwrap();
        assert_eq!(read.web_endpoint, None);
    }
}
