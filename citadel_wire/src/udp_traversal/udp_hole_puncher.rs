//! UDP Hole Punching Implementation
//!
//! This module implements the core UDP hole punching algorithm for NAT traversal,
//! enabling peer-to-peer connections between nodes behind different NATs. It handles
//! the complexities of coordinated connection establishment and socket management.
//!
//! # Features
//!
//! - Asynchronous hole punching implementation
//! - Dual-stack IPv4/IPv6 support
//! - Automatic retry mechanism
//! - Configurable timeouts
//! - NAT-aware socket binding
//! - Encrypted configuration exchange
//! - Network endpoint integration
//!
//! # Important Notes
//!
//! - Requires coordinated peer configuration
//! - Default timeout includes NAT identification time
//! - Multiple retries on failure (max 3)
//! - Socket binding optimized for NAT type
//! - IPv6 support depends on peer capability
//!
//! # Related Components
//!
//! - [`crate::nat_identification`] - NAT behavior analysis
//! - [`crate::udp_traversal::hole_punch_config`] - Configuration
//! - [`crate::standard::socket_helpers`] - Socket utilities
//! - [`crate::udp_traversal::hole_punched_socket`] - Socket management
//!

use crate::nat_identification::{NatType, IDENTIFY_TIMEOUT};
use crate::stun_servers::StunServers;
use crate::udp_traversal::abort_on_drop::AbortOnDrop;
use crate::udp_traversal::attempt_commit::{until_committed, AttemptCommit};
use crate::udp_traversal::hole_punch_config::HolePunchConfig;
use crate::udp_traversal::hole_punched_socket::HolePunchedUdpSocket;
use crate::udp_traversal::linear::encrypted_config_container::HolePunchConfigContainer;
use crate::udp_traversal::multi::DualStackUdpHolePuncher;
use crate::udp_traversal::nat_cache::{NetworkKey, LOCAL_NAT};
pub use crate::udp_traversal::paired_attempts::PAIRED_ATTEMPTS_HELLO;
use crate::udp_traversal::paired_attempts::{self, AttemptCoordinator, AttemptLane};
pub use crate::udp_traversal::punch_budget::PunchBudget;
pub use crate::udp_traversal::punch_report::{PunchReport, Punched};
use citadel_io::tokio::net::UdpSocket;
use futures::Future;
use netbeam::reliable_conn::{
    ConnAddr, ReliableOrderedStreamToTarget, ReliableOrderedStreamToTargetExt,
};
use netbeam::sync::network_endpoint::NetworkEndpoint;
use netbeam::sync::subscription::Subscribable;
use netbeam::sync::wire::{Topic, WireRevision};
use netbeam::sync::RelativeNodeType;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

/// The address candidates each peer publishes during the synchronized pre-process exchange.
/// `internal_bind_addrs` are the local bind addresses (loopback/same-LAN reachability);
/// `reflexive_addrs` are the *observed* server-reflexive (external) addresses of the actual
/// hole-punch sockets (ICE-style srflx candidates). Reflexive addrs are exact rather than
/// predicted, so they enable direct traversal for NATs the predictive model cannot infer.
#[derive(Serialize, Deserialize)]
struct HolePunchCandidates {
    internal_bind_addrs: Vec<SocketAddr>,
    reflexive_addrs: Vec<SocketAddr>,
}

pub struct UdpHolePuncher<'a> {
    driver: Pin<Box<dyn Future<Output = Result<Punched, anyhow::Error>> + Send + 'a>>,
}

/// An attempt long enough for a punch over a slow coordination path, for a punch with no deadline
/// of its own to fit (C2S).
pub const STANDALONE_ATTEMPT_TIMEOUT: Duration =
    Duration::from_millis((IDENTIFY_TIMEOUT.as_millis() + 17000) as u64);

/// The topic of the control stream a punch opens on its endpoint, so that a punch one side never
/// starts cannot take the subscription of whatever the other side does next on that endpoint.
pub const HOLE_PUNCH_CONTROL: Topic = Topic::new(0x4850_0001);

impl<'a> UdpHolePuncher<'a> {
    pub fn new(
        conn: &'a NetworkEndpoint,
        encrypted_config_container: HolePunchConfigContainer,
        stun_servers: StunServers,
        budget: PunchBudget,
    ) -> Self {
        Self {
            driver: Box::pin(async move {
                let punched = driver(conn, encrypted_config_container, &stun_servers, budget).await;
                if punched.is_err() {
                    // The kept NAT may be why: the next punch identifies afresh.
                    LOCAL_NAT.invalidate();
                }
                punched
            }),
        }
    }
}

impl<'a> UdpHolePuncher<'a> {
    /// The punched socket with its [`PunchReport`] (awaiting the puncher itself yields the
    /// socket alone).
    pub async fn reported(self) -> Result<Punched, anyhow::Error> {
        self.driver.await
    }
}

impl Future for UdpHolePuncher<'_> {
    type Output = Result<HolePunchedUdpSocket, anyhow::Error>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.driver
            .as_mut()
            .poll(cx)
            .map(|punched| punched.map(|punched| punched.socket))
    }
}

pub const MAX_RETRIES: usize = 3;

/// The peer took no part in the punch at all, as opposed to one that failed.
#[derive(Clone, Copy, Debug)]
pub struct PeerNeverPunched;

impl std::fmt::Display for PeerNeverPunched {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Peer never opened the hole-punch control stream")
    }
}

impl std::error::Error for PeerNeverPunched {}

#[cfg_attr(
    feature = "localhost-testing",
    tracing::instrument(level = "trace", target = "citadel", skip_all, ret, err(Display))
)]
async fn driver(
    conn: &NetworkEndpoint,
    encrypted_config_container: HolePunchConfigContainer,
    stun_servers: &StunServers,
    budget: PunchBudget,
) -> Result<Punched, anyhow::Error> {
    let started = citadel_io::time::Instant::now();
    let deadline = started + budget.total();
    let timeout = budget.attempt();
    let control = conn.on(HOLE_PUNCH_CONTROL);
    // The local NAT is a fact about this host, not about one attempt: it is learned once, while
    // the control stream opens, so that no attempt spends its own slice re-learning it.
    let identify = AbortOnDrop::spawn(local_nat_type(stun_servers.clone()));
    let control = citadel_io::time::timeout(remaining(deadline), control.initiate_subscription())
        .await
        .map_err(|_| PeerNeverPunched)??;
    let local_nat_type = &citadel_io::time::timeout(remaining(deadline), identify)
        .await
        .map_err(|_| anyhow::Error::msg("NAT identification exceeded the hole-punch budget"))?
        .map_err(|err| anyhow::Error::msg(format!("NAT identification panicked: {err:?}")))?;
    paired_attempts::greet(&control).await?;
    let attempts = AttemptCoordinator::new(control, conn.local_addr()?, conn.peer_addr()?);

    let run = async {
        let mut attempt = 1;
        loop {
            log::trace!(target: "citadel", "[driver] Attempt {attempt}/{MAX_RETRIES} starting (timeout: {timeout:?})");
            let lane = attempts.enter(attempt).await?;
            let commit = AttemptCommit::new();
            let task = run_attempt(
                &attempts,
                lane,
                attempt,
                commit.clone(),
                conn.node_type(),
                conn.wire_revision(),
                encrypted_config_container.clone(),
                local_nat_type,
                stun_servers,
            );
            let next = match until_committed(timeout, &commit, task).await {
                Some(AttemptOutcome::Punched(socket)) => {
                    log::trace!(target: "citadel", "[driver] Attempt {attempt} succeeded!");
                    let report = PunchReport {
                        attempt,
                        attempts_allowed: MAX_RETRIES,
                        elapsed: started.elapsed(),
                        local_nat: local_nat_type.class(),
                    };
                    return Ok(Punched { socket, report });
                }
                Some(AttemptOutcome::Failed(err)) => {
                    log::warn!(target: "citadel", "[driver] Attempt {attempt}/{MAX_RETRIES} failed with error: {err:#}");
                    attempt + 1
                }
                Some(AttemptOutcome::PeerMovedOn(peer)) => {
                    log::warn!(target: "citadel", "[driver] Attempt {attempt}/{MAX_RETRIES} abandoned by the peer, which is on attempt {peer}");
                    peer
                }
                None => {
                    log::warn!(target: "citadel", "[driver] Attempt {attempt}/{MAX_RETRIES} timed-out after {timeout:?}");
                    attempt + 1
                }
            };

            if next > MAX_RETRIES {
                log::error!(target: "citadel", "[driver] All {MAX_RETRIES} attempts exhausted, giving up");
                return Err(anyhow::Error::msg("Max retries reached for UDP Traversal"));
            }
            attempt = next;
        }
    };

    let bounded = async {
        citadel_io::tokio::select! {
            res = run => res,
            err = attempts.route_inbound() => Err(anyhow::Error::msg(format!("Hole-punch control stream failed: {err}"))),
        }
    };
    citadel_io::time::timeout(remaining(deadline), bounded)
        .await
        .map_err(|_| {
            anyhow::Error::msg(format!(
                "Hole punch exceeded its budget of {:?}",
                budget.total()
            ))
        })?
}

/// The local NAT for one hole punch. A failed identification is not fatal: the peers may still
/// reach each other at their local addresses (same LAN or host, or no reachable STUN server), so
/// the punch proceeds with an honest "unidentified" NAT carrying the real internal IP.
async fn local_nat_type(stun_servers: StunServers) -> NatType {
    log::trace!(target: "citadel", "[driver] Identifying local NAT type...");
    let network = NetworkKey::current(&stun_servers).await;
    let identified = LOCAL_NAT
        .get_or_identify(network, NatType::identify(&stun_servers))
        .await;
    let local_nat_type = NatType::identified_or_local(identified).await;
    log::trace!(target: "citadel", "[driver] local NAT type: {local_nat_type:?}");
    local_nat_type
}

fn remaining(deadline: citadel_io::time::Instant) -> Duration {
    deadline.saturating_duration_since(citadel_io::time::Instant::now())
}

enum AttemptOutcome {
    Punched(HolePunchedUdpSocket),
    Failed(anyhow::Error),
    PeerMovedOn(usize),
}

/// Runs `attempt` once the peer is on it too, and ends it as soon as the peer
/// abandons it.
#[allow(clippy::too_many_arguments)]
async fn run_attempt<S: ReliableOrderedStreamToTarget + 'static>(
    attempts: &AttemptCoordinator<S>,
    lane: AttemptLane<S>,
    attempt: usize,
    commit: AttemptCommit,
    node_type: RelativeNodeType,
    wire: WireRevision,
    encrypted_config_container: HolePunchConfigContainer,
    local_nat_type: &NatType,
    stun_servers: &StunServers,
) -> AttemptOutcome {
    let peer = attempts.peer_reached(attempt).await;
    if peer > attempt {
        return AttemptOutcome::PeerMovedOn(peer);
    }

    let punch = async {
        let endpoint = NetworkEndpoint::register(node_type, lane, wire).await?;
        driver_inner(
            &endpoint,
            encrypted_config_container,
            local_nat_type,
            stun_servers,
            commit,
        )
        .await
    };

    citadel_io::tokio::select! {
        res = punch => match res {
            Ok(socket) => AttemptOutcome::Punched(socket),
            Err(err) => AttemptOutcome::Failed(err),
        },
        peer = attempts.peer_reached(attempt + 1) => AttemptOutcome::PeerMovedOn(peer),
    }
}

async fn driver_inner(
    conn: &NetworkEndpoint,
    encrypted_config_container: HolePunchConfigContainer,
    local_nat_type: &NatType,
    stun_servers: &StunServers,
    commit: AttemptCommit,
) -> Result<HolePunchedUdpSocket, anyhow::Error> {
    log::trace!(target: "citadel", "[driver] Starting hole puncher ...");

    // Step 1: Initiate subscription - this can fail if NetworkEndpoint is stale/closed
    log::trace!(target: "citadel", "[driver] Step 1: Initiating subscription...");
    let stream = match conn.initiate_subscription().await {
        Ok(s) => {
            log::trace!(target: "citadel", "[driver] Step 1: Subscription successful");
            s
        }
        Err(e) => {
            log::error!(target: "citadel", "[driver] Step 1 FAILED: Subscription error: {e:#}");
            return Err(e);
        }
    };
    let stream = &stream;

    // Step 2, identifying the local NAT, ran once for the whole punch (see `driver`).

    // Step 3: Exchange NAT types with peer
    log::trace!(target: "citadel", "[driver] Step 3: Exchanging NAT types with peer...");
    if let Err(e) = stream.send_serialized(local_nat_type).await {
        log::error!(target: "citadel", "[driver] Step 3 FAILED: Send NAT type error: {e:?}");
        return Err(anyhow::Error::from(e));
    }
    log::trace!(target: "citadel", "[driver] Step 3a: Sent local NAT type, waiting for peer...");
    let peer_nat_type = match stream.recv_serialized::<NatType>().await {
        Ok(nat) => {
            log::trace!(target: "citadel", "[driver] Step 3: Received peer NAT type: {nat:?}");
            nat
        }
        Err(e) => {
            log::error!(target: "citadel", "[driver] Step 3 FAILED: Receive NAT type error: {e:?}");
            return Err(e.into());
        }
    };
    let peer_nat_type = &peer_nat_type;

    let local_initial_socket = get_optimal_bind_socket(local_nat_type, peer_nat_type)?;
    let internal_bind_addr_optimal = local_initial_socket.local_addr()?;
    let mut sockets = vec![local_initial_socket];
    let mut internal_addresses = vec![routable_candidate(
        internal_bind_addr_optimal,
        local_nat_type,
    )];
    if internal_bind_addr_optimal.is_ipv6() {
        let additional_socket = crate::socket_helpers::get_udp_socket("0.0.0.0:0")?;
        internal_addresses.push(routable_candidate(
            additional_socket.local_addr()?,
            local_nat_type,
        ));
        sockets.push(additional_socket);
    }

    // Step 3b: ICE-style — observe the *actual* external mapping of each hole-punch socket
    // via STUN, rather than relying solely on the predictive NAT model. This lets traversal
    // succeed for endpoint-independent NATs that randomize the external port. Failure to probe
    // is non-fatal: we simply fall back to the predicted bands.
    let local_reflexive_addrs = probe_reflexive_addrs(&sockets, stun_servers).await;
    log::info!(target: "citadel", "[driver] Local reflexive (srflx) addrs: {local_reflexive_addrs:?}");

    // Step 4: Exchange address candidates, synchronizing the beginning of the hole punch process
    log::trace!(target: "citadel", "[driver] Step 4: Exchanging address candidates...");
    let local_candidates = HolePunchCandidates {
        internal_bind_addrs: internal_addresses,
        reflexive_addrs: local_reflexive_addrs,
    };
    let peer_candidates = match conn.sync_exchange_payload(local_candidates).await {
        Ok(candidates) => {
            log::trace!(target: "citadel", "[driver] Step 4: Sync exchange successful, peer internal: {:?}, peer reflexive: {:?}", candidates.internal_bind_addrs, candidates.reflexive_addrs);
            candidates
        }
        Err(e) => {
            log::error!(target: "citadel", "[driver] Step 4 FAILED: Sync exchange error: {e:#}");
            return Err(e);
        }
    };
    let peer_internal_bind_addrs = peer_candidates.internal_bind_addrs;
    log::info!(target: "citadel", "\n~~~~~~~~~~~~\n [driver] Local NAT type: {local_nat_type:?}\n Peer NAT type: {peer_nat_type:?}");
    log::info!(target: "citadel", "[driver] Local internal bind addr: {internal_bind_addr_optimal:?}\nPeer internal bind addr: {peer_internal_bind_addrs:?}");
    log::info!(target: "citadel", "\n~~~~~~~~~~~~\n");
    // the next functions takes everything insofar obtained into account without causing collisions with any existing
    // connections (e.g., no conflicts with the primary stream existing in conn)
    let hole_punch_config = HolePunchConfig::new(
        peer_nat_type,
        &peer_internal_bind_addrs,
        &peer_candidates.reflexive_addrs,
        sockets,
    )?;

    // Step 5: Execute DualStackUdpHolePuncher
    let conn = conn.clone();
    log::trace!(target: "citadel", "[driver] Step 5: Creating and executing DualStackUdpHolePuncher...");
    let hole_puncher = match DualStackUdpHolePuncher::new(
        conn.node_type(),
        encrypted_config_container,
        hole_punch_config,
        conn,
        commit,
    ) {
        Ok(hp) => {
            log::trace!(target: "citadel", "[driver] Step 5a: DualStackUdpHolePuncher created successfully");
            hp
        }
        Err(e) => {
            log::error!(target: "citadel", "[driver] Step 5 FAILED: DualStackUdpHolePuncher creation error: {e:#}");
            return Err(e);
        }
    };

    log::trace!(target: "citadel", "[driver] Step 5b: Awaiting hole punch result...");
    let res = hole_puncher.await;

    match &res {
        Ok(socket) => log::info!(target: "citadel", "Hole Punch Status: Ok({socket:?})"),
        Err(err) => log::info!(target: "citadel", "Hole Punch Status: Err({err:#})"),
    }

    res.map_err(|err| {
        anyhow::Error::msg(format!(
            "**HOLE-PUNCH-ERR**: {err:#} | local_nat_type: {local_nat_type:?} | peer_nat_type: {peer_nat_type:?}",
        ))
    })
}

/// Concurrently STUN-probes each hole-punch socket for its server-reflexive (external)
/// address. Probes run in parallel and degrade gracefully: any socket that fails to obtain
/// a reflexive address (e.g. IPv6, or no STUN server reachable) is simply omitted.
async fn probe_reflexive_addrs(
    sockets: &[UdpSocket],
    stun_servers: &StunServers,
) -> Vec<SocketAddr> {
    // Under localhost-testing there are no reachable STUN servers; skip probing entirely
    // (the configured servers would be unreachable and just add latency).
    if cfg!(feature = "localhost-testing") {
        return Vec::new();
    }

    let probes = sockets
        .iter()
        .map(|socket| NatType::get_reflexive_addr(socket, stun_servers));
    futures::future::join_all(probes)
        .await
        .into_iter()
        .flatten()
        .collect()
}

/// since the NAT traversal process always ensures that both public-facing and loopback
/// cases are covered, we can start by binding to 0.0.0.0, knowing that 127.0.0.1 will
/// also be covered automatically
///
/// Suppose A binds to ipv6 addr, and B binds to ipv4 addr, then B cannot send packets to
/// A. Only A can send to B via ipv4-mapped-v6 addrs. In order for B to send packets back to A,
/// B will need the ipv4 address of A.
/// Replaces a wildcard bind address with one a peer can actually reach.
///
/// `get_optimal_bind_socket` binds `[::]:0` or `0.0.0.0:0`, so `local_addr()`
/// returns that wildcard with a real ephemeral port. Those values are advertised
/// as `internal_bind_addrs` — candidates the peer is asked to punch to — and a
/// peer cannot connect to `0.0.0.0` or `[::]`. Observed in CI as
/// `[Hole-punch/Err] invalid remote address: 0.0.0.0:54960` and the `[::]`
/// equivalent, in whichever family the branch above chose.
///
/// Substitution rather than removal: the peer pools these candidates by address
/// family against its own sockets (see `HolePunchConfig::new`), so a dropped
/// entry would cost it the only candidate of that family.
///
/// Falls back to the wildcard unchanged when no internal IP is known, which is
/// the previous behaviour.
fn routable_candidate(addr: SocketAddr, local_nat_type: &NatType) -> SocketAddr {
    if !addr.ip().is_unspecified() {
        return addr;
    }
    let Some(internal_ip) = local_nat_type.ip_info.as_ref().map(|info| info.internal_ip) else {
        return addr;
    };
    match (addr, internal_ip) {
        // Same family: substitute directly.
        (SocketAddr::V4(_), IpAddr::V4(_)) | (SocketAddr::V6(_), IpAddr::V6(_)) => {
            SocketAddr::new(internal_ip, addr.port())
        }
        // An IPv6 wildcard on a host whose only internal address is IPv4.
        //
        // This happens whenever `get_optimal_bind_socket` takes its `[::]:0`
        // branch without the host having an IPv6 internal address to offer --
        // which is the common case, because `external_ipv6` is populated from an
        // endpoint that answers over whatever transport reaches it and so holds
        // an IPv4 address on IPv4-only hosts.
        //
        // The `[::]` bind is dual-stack on purpose ("allows both conns from
        // loopback and public internet"), so the socket IS reachable at the
        // host's IPv4 address -- expressed to a v6 peer as the IPv4-mapped form.
        // Advertising that is strictly better than advertising `[::]`, which no
        // peer can connect to at all.
        //
        // Deliberately NOT done by changing which socket is bound: an earlier
        // attempt filtered the bogus `external_ipv6` instead, which pushed such
        // hosts onto the `0.0.0.0` branch and cost the dual-stack reach that
        // `test_p2p_after_one_c2s_disconnect` depends on. This leaves the bind
        // exactly as it was and corrects only what is advertised.
        (SocketAddr::V6(v6), IpAddr::V4(v4)) => {
            SocketAddr::new(IpAddr::V6(v4.to_ipv6_mapped()), v6.port())
        }
        // An IPv4 wildcard with only an IPv6 internal address: a v4 socket
        // cannot be reached at a v6 address, so there is nothing better to say.
        (SocketAddr::V4(_), IpAddr::V6(_)) => addr,
    }
}

pub fn get_optimal_bind_socket(
    local_nat_info: &NatType,
    peer_nat_info: &NatType,
) -> Result<UdpSocket, anyhow::Error> {
    let mut local_has_an_external_ipv6_addr = false;
    let mut peer_has_an_external_ipv6_addr = false;

    if let Some(other_info) = local_nat_info.ip_addr_info() {
        if other_info.external_ipv6.is_some() {
            local_has_an_external_ipv6_addr = true;
        }
    }

    if let Some(other_info) = peer_nat_info.ip_addr_info() {
        if other_info.external_ipv6.is_some() {
            peer_has_an_external_ipv6_addr = true;
        }
    }

    let local_allows_ipv6 = local_nat_info.is_ipv6_compatible();
    let peer_allows_ipv6 = peer_nat_info.is_ipv6_compatible();

    // Windows binds `[::]` as IPv6-ONLY.
    //
    // `socket_helpers::setup_base_socket` enables dual-stack with
    // `set_only_v6(false)` on every platform EXCEPT Windows, where doing so
    // "causes WSAEINVAL (error 10022) when Quinn creates QUIC endpoints". So on
    // Windows a `[::]` socket cannot carry IPv4 traffic at all, and choosing
    // that branch without a genuine IPv6 internal address to advertise leaves
    // the peer with `[::]` and nothing usable — the punch then hangs rather
    // than failing fast.
    //
    // Elsewhere the socket IS dual-stack, so `routable_candidate` can advertise
    // the IPv4 internal address in mapped form and the branch stays useful.
    let socket_will_be_dual_stack = !cfg!(windows);
    let have_ipv6_internal_addr = local_nat_info
        .ip_addr_info()
        .map(|info| info.internal_ip.is_ipv6())
        .unwrap_or(false);

    // only bind to ipv6 if v6 is enabled locally, and, both nodes have an external ipv6 addr,
    // AND, the peer allows ipv6, then go with ipv6
    if local_allows_ipv6
        && local_has_an_external_ipv6_addr
        && peer_has_an_external_ipv6_addr
        && peer_allows_ipv6
        && (socket_will_be_dual_stack || have_ipv6_internal_addr)
    {
        // bind to IN_ADDR6_ANY. Allows both conns from loopback and public internet
        crate::socket_helpers::get_udp_socket("[::]:0")
    } else {
        crate::socket_helpers::get_udp_socket("0.0.0.0:0")
    }
}

pub trait EndpointHolePunchExt {
    /// Punches a hole to the peer on the other end of this endpoint, learning the local NAT
    /// and each socket's reflexive address from `stun_servers`, within `budget`.
    fn begin_udp_hole_punch(
        &self,
        encrypted_config_container: HolePunchConfigContainer,
        stun_servers: StunServers,
        budget: PunchBudget,
    ) -> UdpHolePuncher<'_>;
}

impl EndpointHolePunchExt for NetworkEndpoint {
    fn begin_udp_hole_punch(
        &self,
        encrypted_config_container: HolePunchConfigContainer,
        stun_servers: StunServers,
        budget: PunchBudget,
    ) -> UdpHolePuncher<'_> {
        UdpHolePuncher::new(self, encrypted_config_container, stun_servers, budget)
    }
}

#[cfg(test)]
mod tests {
    use crate::udp_traversal::udp_hole_puncher::EndpointHolePunchExt;
    use citadel_io::tokio;
    use netbeam::sync::test_utils::create_streams_with_addrs_and_lag;
    use rstest::rstest;

    #[rstest]
    #[case(0)]
    #[case(50)]
    #[case(70)]
    #[tokio::test]
    async fn test_dual_hole_puncher(#[case] lag: usize) {
        citadel_logging::setup_log();

        let (server_stream, client_stream) = create_streams_with_addrs_and_lag(lag).await;

        let server = async move {
            let res = server_stream
                .begin_udp_hole_punch(
                    crate::udp_traversal::linear::encrypted_config_container::identity_for_tests(),
                    crate::stun_servers::unanswered_loopback(),
                    super::PunchBudget::per_attempt(super::STANDALONE_ATTEMPT_TIMEOUT),
                )
                .await;
            log::trace!(target: "citadel", "Server res: {res:?}");
            res.unwrap()
        };

        let client = async move {
            let res = client_stream
                .begin_udp_hole_punch(
                    crate::udp_traversal::linear::encrypted_config_container::identity_for_tests(),
                    crate::stun_servers::unanswered_loopback(),
                    super::PunchBudget::per_attempt(super::STANDALONE_ATTEMPT_TIMEOUT),
                )
                .await;
            log::trace!(target: "citadel", "Client res: {res:?}");
            res.unwrap()
        };

        let server = citadel_io::tokio::task::spawn(server);
        let client = citadel_io::tokio::task::spawn(client);
        let (res0, res1) = citadel_io::tokio::join!(server, client);
        log::trace!(target: "citadel", "JOIN complete! {res0:?} | {res1:?}");
        let (_res0, _res1) = (res0.unwrap(), res1.unwrap());

        // due to the error "An existing connection was forcibly closed by the remote host",
        // we must gate this test on localhost-testing + NOT windows
        #[cfg(not(target_os = "windows"))]
        {
            let dummy_bytes = b"Hello, world!";

            log::trace!(target: "citadel", "A");
            _res0
                .send_to(dummy_bytes as &[u8], _res0.addr.send_address)
                .await
                .unwrap();
            log::trace!(target: "citadel", "B");
            let buf = &mut [0u8; 4096];
            let (len, _addr) = _res1.recv_from(buf).await.unwrap();
            //assert_eq!(res1.addr.receive_address, addr);
            log::trace!(target: "citadel", "C");
            assert_ne!(len, 0);
            _res1
                .send_to(dummy_bytes, _res1.addr.send_address)
                .await
                .unwrap();
            let (len, _addr) = _res0.recv_from(buf).await.unwrap();
            assert_ne!(len, 0);
            //assert_eq!(res0.addr.receive_address, addr);
            log::trace!(target: "citadel", "D");
        }
    }

    /// Both sides on one current-thread runtime that is stalled periodically, as
    /// a loaded machine stalls it. A stall longer than the loser's 100 ms kill
    /// resend, or one that lands between the winner's `done` and its reader,
    /// used to fail one side while both held a working socket; the other side
    /// had already returned, so the retry could not recover either.
    ///
    /// The punch's budget is one attempt of the punch's own time. The stalls this test injects
    /// are not that time: the guard counted them for two months, and a slow runner, which needs
    /// more stalls for the same work, spent the budget on them (#391, 20.168 s). The injected
    /// stalls stop after one budget's worth, so a punch that hangs is still caught within one
    /// budget of running afterwards. Nor is a freeze of the host's: the guard counts the budget
    /// in ticks of runnable time, as the punch's receive window does, so a freeze is one tick.
    #[cfg(not(target_os = "windows"))]
    #[cfg_attr(coverage, ignore)]
    #[tokio::test]
    async fn test_dual_hole_puncher_survives_executor_stalls() {
        use rand::Rng;
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::Arc;
        use std::time::Duration;
        citadel_logging::setup_log();

        const BUDGET: Duration = super::STANDALONE_ATTEMPT_TIMEOUT;
        let (server_stream, client_stream) = create_streams_with_addrs_and_lag(0).await;
        // The time this test itself has held the executor, in ms.
        let stalled = Arc::new(AtomicU64::new(0));
        let stalled_for = {
            let stalled = stalled.clone();
            move || Duration::from_millis(stalled.load(Ordering::Relaxed))
        };
        // Random, so that repeated runs land stalls in different windows.
        let staller = citadel_io::tokio::spawn({
            let stalled_for = stalled_for.clone();
            async move {
                while stalled_for() < BUDGET {
                    let (between, stall) = {
                        let mut rng = rand::thread_rng();
                        (rng.gen_range(0..60), rng.gen_range(50..3500))
                    };
                    citadel_io::tokio::time::sleep(Duration::from_millis(between)).await;
                    // Deliberately blocks the executor, and with it both punchers.
                    std::thread::sleep(Duration::from_millis(stall));
                    stalled.fetch_add(stall, Ordering::Relaxed);
                }
            }
        });

        let server = async move {
            server_stream
                .begin_udp_hole_punch(
                    crate::udp_traversal::linear::encrypted_config_container::identity_for_tests(),
                    crate::stun_servers::unanswered_loopback(),
                    super::PunchBudget::per_attempt(super::STANDALONE_ATTEMPT_TIMEOUT),
                )
                .await
                .map_err(|e| e.to_string())
        };
        let client = async move {
            client_stream
                .begin_udp_hole_punch(
                    crate::udp_traversal::linear::encrypted_config_container::identity_for_tests(),
                    crate::stun_servers::unanswered_loopback(),
                    super::PunchBudget::per_attempt(super::STANDALONE_ATTEMPT_TIMEOUT),
                )
                .await
                .map_err(|e| e.to_string())
        };
        let started = citadel_io::time::Instant::now();
        let punched = async move { citadel_io::tokio::join!(server, client) };
        // Counted as the punch's own time, the way its receive window is: a stall, injected here
        // or the host's, is one tick, whatever its length.
        let budget_spent = citadel_io::time::runnable_window(BUDGET);
        let (res0, res1) = citadel_io::tokio::select! {
            biased;
            punched = punched => punched,
            _ = budget_spent => panic!(
                "a hole punch attempt hung past its budget: {:?} elapsed, {:?} of it stalled by this test",
                started.elapsed(),
                stalled_for()
            ),
        };
        staller.abort();
        let (s0, s1) = (
            res0.expect("server punch err"),
            res1.expect("client punch err"),
        );

        let dummy = b"Hello, world!";
        s0.send_to(dummy as &[u8], s0.addr.send_address)
            .await
            .unwrap();
        let buf = &mut [0u8; 4096];
        let (len, _) = s1.recv_from(buf).await.unwrap();
        assert_ne!(len, 0);
    }

    /// Regression test for the hole-punch consensus under high coordination-channel lag — and, since
    /// the retry-desync fix, for the RETRY-RECOVERY path itself. `NetworkConnSimulator` adds a random
    /// 1x..2x delay per message, so 450 ms here means up to 900 ms/msg. That puts a single consensus
    /// attempt right at the production per-attempt timeout (`STANDALONE_ATTEMPT_TIMEOUT = IDENTIFY_TIMEOUT + 17s
    /// = 20s`), so the unlucky-tail runs exceed it and trigger a RETRY.
    ///
    /// Previously a retry was fatal: re-running the driver re-created the multiplex subscriptions,
    /// and because each attempt consumes a *variable* number of ids, a cancelled attempt left the two
    /// peers' subscription counters skewed — every later subscription then paired on mismatched ids,
    /// the consensus never agreed, the punched paths mismatched, and the exchange deadlocked. Each
    /// attempt now runs on a fresh endpoint over its own numbered lane (`paired_attempts`), and the
    /// endpoints pair every subscription by an id the receiver proposes and the initiator answers
    /// (`netbeam::sync::wire::WireRevision::Exchanged`), so a retry RECOVERS. At 450 ms this passes
    /// by *succeeding on retry*, which is what it guards. The budget below is sized to absorb a 20s
    /// attempt timeout + the recovering retry.
    #[cfg(not(target_os = "windows"))]
    // Skipped under coverage: llvm-cov instrumentation slows the consensus past the
    // (production) per-attempt timeout, deadlocking this lag-calibrated test in the
    // instrumented environment only. It still runs uninstrumented in the core_libs CI job.
    #[cfg_attr(coverage, ignore)]
    #[tokio::test]
    async fn test_dual_hole_puncher_high_lag_consensus() {
        use std::time::Duration;
        citadel_logging::setup_log();
        const LAG_MS: usize = 450;
        const ITERS: usize = 5;
        // Derive the per-iter budget from the production retry envelope (SSOT) rather than a magic
        // literal that silently drifts if STANDALONE_ATTEMPT_TIMEOUT/MAX_RETRIES change: a full run is at most
        // MAX_RETRIES attempt-timeouts, plus slack for the post-consensus datagram round-trip. This
        // is exactly the production worst case — NOT inflated — so a genuine consensus deadlock still
        // trips it. (The actual flake fix is running this job in --release; see validate.yml.)
        const DATAGRAM_EXCHANGE_SLACK: Duration = Duration::from_secs(15);
        let per_iter_timeout = super::STANDALONE_ATTEMPT_TIMEOUT
            .saturating_mul(super::MAX_RETRIES as u32)
            .saturating_add(DATAGRAM_EXCHANGE_SLACK);

        for i in 0..ITERS {
            let (server_stream, client_stream) = create_streams_with_addrs_and_lag(LAG_MS).await;

            let iteration = async move {
                let server = citadel_io::tokio::task::spawn(async move {
                    server_stream
                        .begin_udp_hole_punch(
                            crate::udp_traversal::linear::encrypted_config_container::identity_for_tests(),
                            crate::stun_servers::unanswered_loopback(),
                            super::PunchBudget::per_attempt(super::STANDALONE_ATTEMPT_TIMEOUT),
                        )
                        .await
                        .map_err(|e| e.to_string())
                });
                let client = citadel_io::tokio::task::spawn(async move {
                    client_stream
                        .begin_udp_hole_punch(
                            crate::udp_traversal::linear::encrypted_config_container::identity_for_tests(),
                            crate::stun_servers::unanswered_loopback(),
                            super::PunchBudget::per_attempt(super::STANDALONE_ATTEMPT_TIMEOUT),
                        )
                        .await
                        .map_err(|e| e.to_string())
                });
                let (res0, res1) = citadel_io::tokio::join!(server, client);
                let s0 = res0
                    .expect("server task panicked")
                    .expect("server punch err");
                let s1 = res1
                    .expect("client task panicked")
                    .expect("client punch err");

                // Exchange a datagram both ways. If the consensus failed and the two sides
                // picked mismatched candidate sockets, this hangs and the per-iter timeout fires.
                let dummy = b"Hello, world!";
                s0.send_to(dummy as &[u8], s0.addr.send_address)
                    .await
                    .unwrap();
                let buf = &mut [0u8; 4096];
                let (len, _) = s1.recv_from(buf).await.unwrap();
                assert_ne!(len, 0);
                s1.send_to(dummy as &[u8], s1.addr.send_address)
                    .await
                    .unwrap();
                let (len, _) = s0.recv_from(buf).await.unwrap();
                assert_ne!(len, 0);
            };

            match citadel_io::tokio::time::timeout(per_iter_timeout, iteration).await {
                Ok(()) => {
                    log::info!(target: "citadel", "[hole-punch-consensus] iter {i}/{ITERS} OK")
                }
                Err(_) => {
                    panic!("iter {i}: hole-punch consensus deadlocked at lag {LAG_MS}ms (per-attempt timeout too short?)")
                }
            }
        }
    }
}

#[cfg(test)]
mod routable_candidate_tests {
    use super::routable_candidate;
    use crate::standard::nat_identification::NatType;
    use async_ip::IpAddressInfo;
    use std::net::{IpAddr, SocketAddr};
    use std::str::FromStr;

    fn nat_with(internal_ip: Option<&str>) -> NatType {
        NatType {
            ip_info: internal_ip.map(|ip| IpAddressInfo {
                internal_ip: IpAddr::from_str(ip).unwrap(),
                external_ipv6: None,
            }),
            ..Default::default()
        }
    }

    /// The defect: a socket bound to a wildcard advertises that wildcard, and a
    /// peer cannot punch to `0.0.0.0`.
    #[test]
    fn a_wildcard_is_replaced_by_the_internal_ip_keeping_the_port() {
        let advertised = routable_candidate(
            SocketAddr::from_str("0.0.0.0:54960").unwrap(),
            &nat_with(Some("10.1.0.156")),
        );
        assert_eq!(
            advertised,
            SocketAddr::from_str("10.1.0.156:54960").unwrap(),
            "the peer was handed an address it cannot connect to"
        );
    }

    #[test]
    fn an_ipv6_wildcard_is_replaced_by_an_ipv6_internal_ip() {
        let advertised = routable_candidate(
            SocketAddr::from_str("[::]:34464").unwrap(),
            &nat_with(Some("fd00::1")),
        );
        assert_eq!(advertised, SocketAddr::from_str("[fd00::1]:34464").unwrap());
    }

    /// The case #280 left unsolved, and the one CI kept failing on.
    ///
    /// `[::]` is bound dual-stack on purpose, so the socket IS reachable at the
    /// host's IPv4 address — expressed to a v6 peer as the IPv4-mapped form.
    /// Advertising that beats advertising `[::]`, which nothing can connect to.
    #[test]
    fn an_ipv6_wildcard_with_only_an_ipv4_internal_ip_advertises_the_mapped_form() {
        let advertised = routable_candidate(
            SocketAddr::from_str("[::]:47790").unwrap(),
            &nat_with(Some("10.1.1.120")),
        );
        assert_eq!(
            advertised,
            SocketAddr::from_str("[::ffff:10.1.1.120]:47790").unwrap(),
            "the peer was handed [::], which it cannot connect to"
        );
    }

    /// The reverse has no answer: a v4 socket cannot be reached at a v6 address.
    #[test]
    fn an_ipv4_wildcard_with_only_an_ipv6_internal_ip_is_left_alone() {
        let wildcard = SocketAddr::from_str("0.0.0.0:34464").unwrap();
        assert_eq!(
            routable_candidate(wildcard, &nat_with(Some("fd00::1"))),
            wildcard,
            "an IPv6 address was substituted into an IPv4 candidate"
        );
    }

    /// Previous behaviour when nothing better is known.
    #[test]
    fn without_ip_info_the_address_is_unchanged() {
        let wildcard = SocketAddr::from_str("0.0.0.0:54960").unwrap();
        assert_eq!(routable_candidate(wildcard, &nat_with(None)), wildcard);
    }

    #[test]
    fn a_routable_address_is_never_touched() {
        let real = SocketAddr::from_str("192.168.1.7:9000").unwrap();
        assert_eq!(
            routable_candidate(real, &nat_with(Some("10.1.0.156"))),
            real
        );
    }
}

// These tests time each attempt (4 s) against a loopback punch. Without `localhost-testing`,
// every attempt first runs the production NAT identification: it waits on the unanswered
// loopback STUN servers and asks async_ip's public endpoints for the host's addresses, which
// spends 3 s of the 4 s and needs the network. They pair attempts, not identify NATs, so they
// run only with the feature (as CI's citadel_wire legs do).
#[cfg(all(test, feature = "localhost-testing"))]
#[path = "attempt_pairing_tests.rs"]
mod attempt_pairing_tests;

// Loopback punches; the same localhost NAT model as `attempt_pairing_tests` above.
#[cfg(all(test, feature = "localhost-testing"))]
#[path = "sealed_punch_tests.rs"]
mod sealed_punch_tests;

// Loopback punches; the same localhost NAT model as `attempt_pairing_tests` above.
#[cfg(all(test, feature = "localhost-testing"))]
#[path = "punch_report_tests.rs"]
mod punch_report_tests;
