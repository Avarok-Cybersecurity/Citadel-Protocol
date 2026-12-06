//! Live: classifies this host's NAT against public STUN servers. Never run by the pull-request
//! pipeline, where the runner's internet path, not the code, decided the result (a macOS runner
//! timed out reaching them: "FirewallNatIdentTimeout (87): NAT identification elapsed"). The
//! identification itself is tested against local responders (`nat_identify_with_a_silent_server`,
//! `nat_identify_under_stall`); this checks the real internet path, in the `Live network` workflow:
//!
//! ```text
//! cargo nextest run -p citadel_wire --test nat_identify_live --run-ignored only
//! ```
// `localhost-testing` short-circuits identification to `NatType::offline()`.
#![cfg(not(any(target_family = "wasm", feature = "localhost-testing")))]

use citadel_io::tokio;
use citadel_wire::nat_identification::NatType;
use citadel_wire::stun_servers::StunServers;

#[ignore = "live: needs this host to reach public STUN servers"]
#[tokio::test]
async fn this_hosts_nat_is_identified_by_public_stun_servers() {
    citadel_logging::setup_log();
    let servers = StunServers::new([
        "global.stun.twilio.com:3478",
        "stun1.l.google.com:19302",
        "stun4.l.google.com:19302",
    ])
    .unwrap();
    let nat_type = NatType::identify(&servers)
        .await
        .expect("public STUN servers did not identify this host's NAT");
    let traversal = nat_type.traversal_type_required();
    log::info!(target: "citadel", "NAT type: {nat_type:?} | reaching this node needs {traversal:?}");
}
