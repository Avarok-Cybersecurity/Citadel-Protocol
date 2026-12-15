# Changelog

## Unreleased

### Added

- **A browser node sends, receives and keeps files.** A node whose accounts are in OPFS or
  IndexedDB takes file transfers and holds RE-VFS objects as one on a filesystem does; it had
  refused both. `BackendType::file_store()` gives an application the store and the directory its
  node keeps files in, and `StoredObject` sends a file from one without holding it in memory.
  `FileIO` gains `stat`, `read_range` and `available_bytes`, `AsyncStreamWriter` gains `abort`,
  and `ObjectSource` gains `try_get_async_stream`, each with a default, so existing
  implementations still compile. `file_names::sanitize_file_name` makes a received name safe.
- **Several values of an account are changed in one write**
  (`BackendConnection::change_byte_map_values`), so a crash leaves none of them or all. Backends
  other than files and memory have a default that makes them one by one.
- **The objects a node holds for others can be listed, read and removed**
  (`FileStore::held_objects`, `held_object`, `held_object_file`, `remove_held_object`), so an
  application can move them to another store. `backend_kv_store::DATA_MAP_KEY` is public.
- **A stored RE-VFS object names the length of its groups**, so one sealed in groups of a size of
  its owner's choosing opens again. Objects stored before still open, and an older node still
  reads the new records.

### Changed

- `VirtualObjectMetadata::plaintext_length` is an `ObjectLength`: a `usize` as before, and a `u64`
  on wasm32, where a node can now keep objects larger than 4 GB. The wire form is unchanged, and so
  are the TypeScript bindings; `@avarok/citadel-protocol-types` is 0.15.5 because the Rust types it
  is generated from changed.
- `BackendConnection::stream_object_to_backend` and `stream_pulled_object_to_backend` take an
  `ObjectGroups`, a bounded `tokio::sync::mpsc::Receiver<Vec<u8>>`, in place of an unbounded one.
  A backend drains it as before; what feeds it now waits while the backend is behind.

### Fixed

- **A receiver whose store is slower than the network holds at most a few groups for it, and the
  sender goes at the store's pace.** Reassembled groups queued for the store without limit, and
  each was acked before any of it was written. A group's acks now leave once it is with the
  backend, and a sender that keeps sending past its acks fails with
  `ErrorCode::FileTransferAheadOfStore` (667). Nothing on the wire changed.

- **A request to register with someone who is away stands until they answer it.** It could be
  answered only while the asker stayed signed in, for an hour at most, and a ninth repeat came back
  as a refusal. The server keeps one request a pair, hands it over at sign-in, and connects the two
  when it is accepted, whether or not the asker is there. Only the server needs the update.
- **An invitation made with a group reaches someone who is offline**, as one made later did. It is
  mailed to the owner's peers. Only the server needs the update.
- **A group that ends takes back its invitations.** Those still in the mail are removed, and an
  invitee who has not answered gets `GroupBroadcast::Disconnected`. Only the server needs the update.
- **A transfer that ends early leaves no file.** A sender that vanished, or a disk that filled,
  left the part that had arrived under the file's own name, and replaced a file already there. A
  received file now appears only once all of it is stored. A full store is reported as
  `BackendStorageFull`, and a transfer cut short as `FileTransferIncomplete`.
- **A received file never replaces another.** The second file of a name took the place of the
  first, whoever sent it. It is now kept as "photo (1).png": the number goes before the extension,
  the name stays within 255 bytes, names differing in case alone count as one, and two files
  arriving together never share a name. A transfer that broke off leaves its name free. An object
  pulled from its holder is kept apart, in `transfers/pulled/`, where it replaces the last copy
  (`BackendConnection::stream_pulled_object_to_backend`, with a default). `FileIO` gains `exists`,
  with a default.
- **Deleting an account deletes its files.** At a server, what the account sent it, finished or
  not. At a client, the objects held for, and the copies fetched from, the peers that no other
  account of the node has.
- **A file with nothing in it is sent**, as one empty group.

## 0.15.1

Protocol 0.12.12. A 0.15.0 node is admitted; what it cannot do with this version is said
under each change.

### Fixed

- **A browser node no longer crashes when its network drops.** A browser sends `close` after the
  `error` of a failed WebSocket, and by then the callback for it had been freed. That threw "closure
  invoked recursively or after being dropped", which ended the worker the node runs in. A connect that
  fails, or that its caller stops waiting for, now detaches its callbacks and closes its socket.
- The same error could come from a WebTransport dial, a Firebase request or a security-key prompt
  given up before the browser answered, from ICE gathering given up midway, and from a peer that
  opened a second WebRTC data channel. None of them throws any more.
- A failed WebTransport dial no longer reports an unhandled rejection to the page in Firefox and
  WebKit.
- A failed IndexedDB transaction now reports its cause. It reported `undefined`, and threw the same
  uncaught error when more than one of its requests failed.
- **A browser peer that asked for relays only was connected directly.** The WebRTC path ignored the
  attempt's plan, so `TurnPolicy::RelayOnly` (and a path policy without the direct path) still let the
  peers learn each other's addresses. Only relayed candidates are gathered now, and with no usable
  relay the pair stays on the server relay.
- **A browser peer now uses the relays given for the connection** (`SetPeerTurnConfig`), not only the
  node's `with_turn_servers`.
- **A browser's relayed path is reported as `P2pPath::Turn`**, from its selected candidate pair. It
  was always reported as direct.
- **A browser's offer no longer waits for a relay that never answers.** After 4 s it is sent with the
  candidates found so far.
- **A TURN server that does not answer no longer uses up the relay stage.** Each dead UDP server cost
  15.5 s, one after another. Servers are now raced 500 ms apart, one of each transport before a second
  of any, and a refused port is given up at once, on Windows too, where the refusal arrives as
  `WSAECONNRESET` rather than `ECONNREFUSED`. Each server's IPv4 and IPv6 addresses are raced the
  same way, so an IPv6-only network reaches it.

- **A browser's offer that reached its peer first was lost**, and that peer then waited for it without
  limit. Both ends now start once both are listening, and meeting a peer takes at most 30 s.
- `adopt_account_record` waits its turn behind a write of the same account, and a write that waited
  saves the account as it is then. A save already under way could put the replaced account back,
  in memory and on disk.
- **The link-mode exchange shared its coordination topic id with the shared loss of a direct
  route** (`0x5032_0005`), so a message for one could be taken for the other's. The exchange has an
  id of its own with a 0.15.1 peer, and keeps the old one with a 0.15.0 peer, which can only be met
  there. A test now fails if any two coordination topics share an id.
- **A TURN route nobody used kept its allocation for as long as the connection lived**, refreshed,
  so sessions that were never signed out filled the relay. A TURN route with no message or file for
  5 minutes (`TURN_IDLE_RELEASE`), and nothing holding it, is now released: the connection moves
  to the server relay and stays there until either peer asks for an upgrade, on both peers and
  under both link modes. A managed peer of 0.15.0 is not told of the release and keeps retrying,
  but takes no new allocation, since each retry waits for this side to meet it first; this side
  releases alone after 10 s (`PEER_RELEASE_WAIT`), whatever the old peer does. Direct routes
  cost no relay and are kept. A process that stops can wait for its releases to reach the relay
  (`all_turn_allocations_released`), instead of leaving its allocations to expire.
- **Unreliable datagrams no longer wait behind seconds of older ones.** Each transport held a large
  queue (a WebRTC channel's grew without limit, QUIC's held 1 MiB), so on a slow or lossy link a
  call's audio arrived seconds late. The queues are now a few kilobytes: a WebRTC channel's grows only
  while its data leaves promptly, and the sender learns when there is room, so it can choose what to
  send next instead of queueing everything. Reliable streams, and so messages and files, keep their
  buffers.

### Added

- **A native node and a browser connect to each other directly**, over WebRTC. They could only reach
  each other through the server before. Both need this version; with an older one on either side the
  pair stays on the server relay. Two native nodes still use QUIC. The session inside is the same
  post-quantum one as on every other path, and files between a native node and a browser keep to the
  server relay.
- **Each end of a WebRTC path proves it saw the same two certificates**, inside the peers' own
  encryption, before anything moves onto the path. A server that swapped one while relaying the
  offers is caught, and the pair stays on the server relay. Two browsers of which one is older than
  this version connect as before, without that proof.
- `PathAttemptOutcome::peer_outdated` and `StageFailure::PeerUnmet`: a connection stays on the server
  relay because the peer took no part, and its version is from before the two kinds of node could
  meet. An application can then ask its user to have that person update.
- `NodeBuilder::with_direct_transports` names the transports a node opens direct paths on. By default
  it is all the platform has.
- `RtcHost::create_relay_only_peer` and `RtcPeer::route`, both with a default, so a host written for
  0.15.0 still compiles. Such a host cannot keep a connection to relays only, so a relay-only pair
  stays on the server relay until it implements the first.
- `PathControl::release` gives up a connection's TURN route now; `PathControl::hold` keeps it from
  being released as idle, for traffic the idle rule does not count (UDP datagrams, such as a
  call's); `PathControl::restore_udp_on_retry` asks for the UDP channel back with the next retry
  without asking for a retry, so it never undoes a release.
- `all_turn_allocations_released` and `TURN_RELEASE_TIMEOUT`.
- `citadel_link::LossCause::Released`, for a route given up on purpose. `LossCause` is not
  `#[non_exhaustive]`, so a `match` on it that names every cause needs the new one.
- `OutboundUdpSender::room` waits until the path can take another datagram without queueing it
  behind others, so an application can drop or replace what is stale rather than send it late.
- `RtcChannelSender::poll_ready`, with a default that is always ready, so a host written for 0.15.0
  still compiles. A host that implements it keeps its channel's queue small.
- `citadel_wire::udp_traversal::webrtc`: a WebRTC peer connection for a native node, to meet a browser
  on (data channels only; the crypto is the OpenSSL already linked).

### Changed

- **Rust 1.89 or later is required**, which the WebRTC crate states.

## 0.15.0

### If you use 0.14.0 or 0.13.0

**New projects can't build either one, so please move to 0.15.0.** Both stopped compiling when their
dependencies released new versions: 0.14.0 because it named `tokio` twice, 0.13.0 because it used a
private part of `serde`. A project with an older `Cargo.lock` may still build. The broken 0.14.0
crates are yanked.

- **Rust 1.88 or later is required (breaking).** No minimum was stated before. Every crate now
  states it, so cargo can choose dependency versions that support your compiler.
- **Upgrade every node together (breaking).** 0.15.0 speaks protocol 0.12.11 and refuses anything
  older than 0.12.10. 0.14.0 spoke 0.10.0 and 0.13.0 spoke 0.7.0, so neither can talk to it.
- **We have not tested opening accounts or files stored by 0.14.0 or earlier.** Back them up first.
- **Settings that used to be assumed are now required (breaking).** `NodeBuilder::build` returns an
  error that names the missing one:
  - every node: `with_stun_servers` (three or more), `with_direct_path`, `with_link_manager` and
    `with_max_security_level`;
  - a server as well: `with_path_policy` and `with_server_limits`.

  The examples at the top of the `citadel_sdk` documentation set all of them, and are compiled in CI.
  The other API changes are under Breaking, below.
- **Your dependency tree gains `citadel-wtransport`.** It is a temporary copy of `wtransport` 0.7.2
  with two fixes that are not released yet. We'll return to `wtransport` when they are.

**If you build from the repository rather than crates.io:** a file over about 3 MiB stored with a
peer or server that keeps it on disk could not be read back once stored files were sealed. This
release fixes that, and files stored before it open again. Only the node holding them has to update.
Details are under Fixed, below.

Known limits:

- A debug build can panic in `quinn-proto` 0.11 after a failed change of network path. Release builds
  leave that check out. The fix is on quinn's main branch and not yet in a 0.11 release.
- Build with a stable compiler. A nightly one can select an AVX-512 backend of `curve25519-dalek` 4
  that has a security advisory (RUSTSEC-2026-0620).

All 18 crates now carry one version number. `citadel_link`, `citadel_media`, `citadel_negotiation`
and `citadel_phrase` are published for the first time.

### Added

- **WebTransport carries C2S beside the WebSocket (native).** A server takes WebTransport
  sessions with `NodeBuilder::with_webtransport_listener(WebTransportListen)` (UDP address,
  certificate chain and PKCS#8 key as DER, keep-alive and idle timeout; no self-signed default).
  Each session's one bidirectional stream carries the bytes a WebSocket carries, so the session
  above is unchanged and no wire format changes. A client given
  `with_webtransport_routes(WebTransportRoutes)` dials a server's WebTransport route (an
  `https://` `WebTransportEndpoint`) first and its WebSocket after the routes' head start, or at
  once if WebTransport fails, keeping whichever connects first; the server stays keyed by its
  `WebSocketEndpoint`. New dependency: `wtransport` 0.7 (native only, ring).
- **Browsers dial the WebTransport route too.** A wasm client given routes races the page's
  `WebTransport` against its WebSocket the same way, where the page has WebTransport, and dials
  the WebSocket alone where it has not. The browser verifies the TLS as it does for `wss://`.
  `cargo make test-wasm-webtransport` proves a browser session over WebTransport with the
  WebSocket closed.
- **A WebTransport edge (`WebEdge`).** Takes WebTransport sessions and relays each one's bytes to
  the WebSocket of the server its authority maps to (for example a tenant Durable Object, which
  has no QUIC). It holds no keys and parses nothing, relays only the authorities its `upstream`
  maps (anything else gets 404), and holds at most `max_sessions` at once (429 beyond).

- **Several devices of one account are signed in at once (protocol 0.12.11).** A server holds
  one session per signed-in device, keyed by `(cid, device)`, each with its own session crypto,
  so a second device's login no longer displaces the first. Admission happens once the SYN has
  named its device; a forced login displaces only its own device's session. A connect request
  rings every device of the target account; the first to accept binds the route, and the
  others (at 0.12.11 or later) are told `ANSWERED_ON_ANOTHER_DEVICE`. Account-wide state
  (postings, group ownership, group watches) is released only by the account's last live
  session. A published revocation ends exactly the revoked devices' sessions; a recovery ends
  every session of the account. `ConnectSuccess` and `CitadelClientServerConnection` carry
  `device`. The account's first device is `device_cert::FIRST_DEVICE`, and only it may issue
  enrolment grants while no other device is enrolled. The floor stays at 0.12.9: a 0.12.9 or 0.12.10 node
  is admitted as its account's first device. This is a patch, not a minor, because a deployed
  0.12.9 node refuses any other minor. **Breaking:** `ConnectSuccess` and
  `CitadelClientServerConnection` gain `device`.
- **A device certificate vouches for the device's push wake key.** `DeviceCertificate` carries
  `wake_key_digest` (SHA3-256 of the ML-KEM-768 wake key) in its signed body; a `PairingOffer`
  names it and the approver certifies it. A server app checks a push registration with
  `device_cert_wake::verify_wake_key` against the identity key and list the account published
  (`AccountManager::published_device_identity`), and hears `NodeResult::DevicesRevoked` when a
  published list removes devices. Breaking: `DeviceCertificate::issue`, `JoiningDevice::new`
  and `JoiningDevice::from_parts` take the wake digest explicitly.

- **One identity across an account's devices.** The account's signing key is its identity: it
  certifies another device's ML-DSA-65 key (`citadel_user::device_cert::DeviceCertificate`) and
  revokes devices with a signed, epoch-numbered `RevocationList`. A certified device signs its
  P2P key-exchange stages with its own key under `"citadel-p2p-kex-v2"`, bound to the identity
  key and the certificate, and presents the certificate in `KexAuth::device`; peers pin the
  identity and accept every device it certified and has not revoked. A peer keeps the
  highest-epoch list it has verified, so a replayed older list never undoes a revocation. A
  peer that pinned a device's own key before certificates moves its pin to the identity that
  certified that key. `citadel_user::device_pairing` approves a new device by QR code: the code
  commits to an offer (device key, ML-KEM-1024 key, nonce) carried by a relay, both screens show
  a short code derived from the ML-KEM secret, and only after both confirmations is the
  certificate sealed (ChaCha20-Poly1305) to the new device. **Breaking:** `KexAuth` gains
  `device` and `revocations`; `KexAuth::sign_with` takes the revocation list;
  `P2pKexIdentity::pin_first_key` is replaced by `save_pin(&PinUpdate)` and `revocations`;
  `PeerKexIdentity::Signed` gains `device`. New error codes 690 (`P2pKexDeviceRevoked`) and 691
  (`P2pKexRevocationsInvalid`).
- **One bundle per device.** The server's account record keeps each enrolled device's bundle
  (at most 16), and a SYN is tried against each, so devices no longer share one. A signed-in,
  full-scope session asks for a one-time enrolment grant (`DeviceManagementExt::
  issue_device_enrolment`): ten minutes, spent on first presentation, kept by the server only as
  a hash and bound to the new device's id and ML-DSA key. The new device enrols with it
  (`DeviceEnrolmentExt::enrol_device`, register-shaped `ENROL_START`/`ENROL_DONE`), signing the
  exchange's channel binding with that key, and gets its own bundle and a `DeviceSignIn` key;
  it signs in with `SignInFactors::device`, with no password and no phrase (`AUTH_DEVICE_START`).
  Other devices stay enrolled; the account's first bundle becomes device #1. An account whose
  policy needs a password and a security key refuses devices (694). Recovery clears every
  enrolled device. `publish_revocations` stores the identity-signed list (identity pinned on
  first publish, never older) and removes revoked devices; the server attaches it to the
  sender's relayed key-exchange stages when it is newer than the one sent. Records from before
  load with one bundle. **Breaking:** `HdpSessionInitMode::Recover`
  is `NewDevice(.., NewDeviceAsk)`; `ManagementMessage` gains `Devices`/`DevicesDone`. New error
  codes 692-696.
- **Every node is built with a direct-path policy (breaking).** `NodeBuilder::with_direct_path`
  is required for every node type; `build` refuses a builder without one (`NodeDirectPathMissing`,
  394) or with one the platform cannot hold a path with (`NodeDirectPathInvalid`, 395), whatever
  order it comes in relative to the TLS roots. Production nodes pass
  `PRODUCTION_DIRECT_PATH_POLICY` (probe every 2 s, give a route up after 10 s). The policy now
  lives on the session, not the client config: `WasmClientConfig::direct_path` is gone, and
  `BrowserConnection::new` takes the policy. In a browser it gates and watches the probed data
  channel; natively it sets the P2P QUIC keep-alive and idle timeout on both the listener and the
  dialer, so a blackholed direct route is demoted within the policy's timeout and what it
  swallowed is re-sent over the relay.
- **A managed C2S session outlives its link (protocol 0.12.9).** On a node built with
  `LinkManagerMode::Managed`, a connected session whose stream ends is held rather than ended:
  the server keeps it for `reattach_grace`, and the client dials a fresh path on the heal schedule
  and sends a reattach as that path's first frame, a proof sealed under the session's live
  ratchet and bound to its resume token. On success both ends carry on over the new path with the
  same session, ratchet and queued packets; on a refusal, or once the grace runs out, the session
  ends as a dropped one always did. A legacy node, and a client of a server older than 0.12.9,
  behave as before. While a session is held its server sends it no liveness probes.
- **A client keeps its resume token across restarts.** The token a connect is issued is written
  to the account backend and read back by the next connect when memory has none, so a client that
  restarted while its server still held its session replaces that session instead of being
  refused with `RemoteServerHoldsSession`.
- **Every account has its own P2P signing key.** A client's account record (the CNAC) holds a
  long-lived ML-DSA-65 key, `citadel_user::account_signing_key::AccountSigningKey`, drawn on the
  client at registration and saved with the account. The secret never leaves the client; a
  server's record of a client holds none. `AccountManager::p2p_signing_key(cid)` returns it, and
  draws and saves one, once, for an account registered before the key existed: records written
  by earlier releases still load. `KexAuth::sign_with(&key, body)` is the signature a
  `P2pKexIdentity::sign` returns with it. The key signs only P2P key-exchange transcripts
  (`"citadel-p2p-kex-v1"`). Each device has its own record and so its own key. No wire change:
  the record's format gains a trailing field, and `KexAuth` is unchanged.
- **A group's broadcasts have one order.** The server positions every message and Commit of a
  group, under the lock its fan-out and member replays already take, so every member sees the
  same positions in the same order.
  - **Where a message stands.** `GroupBroadcastPayload::Message` carries `position`
    (`GroupPosition { seq, chain }`) and the sender's `id` (`GroupMessageId`). The sender's answer,
    `GroupBroadcast::MessageResponse`, carries both too, and reaches the sender before any
    broadcast positioned after its message.
  - **Numbers.** They start at 1 for a group, increase, and never repeat, across server restarts
    as well: they are reserved in blocks under the group's owner before they are given, so they
    may skip after a restart. `chain` is `None` until replay arrives.
  - **Sending again.** `GroupChannelSendHalf::send_message_with_id` sends under an id of the
    caller's. A message sent again under its id is not relayed twice: the answer is
    `NotRelayed::AlreadyRelayed`, with the position the first copy was given. `send_message`
    draws a new id each time.
  - **At most once.** A member's node hands each position of a group to the application at most
    once while the process runs. A consumer that keeps state across its own restarts must be
    idempotent by `position.seq`.
  - **Held messages.** What a server holds for an away member comes back in the group's order,
    whatever its clock did, and is removed only once it is handed to the member's stream.
  - **Replay, on the wire.** `GroupBroadcast` carries the replay requests and answers
    (`EnableReplay`, `ReplayEnabled`, `ReplayRefused`, `FetchRange`, `Range`, `Trimmed`,
    `OrderBroken`), `MessageGroupOptions::replay`, and `order` on `Welcome` and `Resumed`. This
    release answers every replay request `GroupReplayRefusal::NotApplicable`.
  - `GroupPosition`, `GroupMessageId`, `GroupLogLimits`, `GroupReplayRefusal`, `GroupOrderInfo`
    and `GroupOrderBroken` are exported by `@avarok/citadel-protocol-types` (0.15.3), with
    `NotRelayed::AlreadyRelayed` and `NotRelayed::NotPositioned`.
- **A group can replay its order.** A group created with `MessageGroupOptions::replay`, or one
  whose owner turns replay on later, keeps every positioned broadcast in one log on its server,
  and a member that was away is replayed what it missed, in order, before anything live.
  - **Server.** `NodeBuilder::with_group_log_limits(GroupLogLimits)` sets the most a server keeps
    of one group's log. Without the call it keeps none, and refuses replay with
    `GroupReplayRefusal::NotKept`. A group's own limits are held to the server's, and a group
    whose limits cannot carry a `MIN_REPLAY_BODY_BYTES` (16 384-byte) body is refused
    (`TooSmall`). In a replay group a message larger than `limits.max_message_bytes` is refused
    with `GroupMessageRefusal::TooLarge`.
  - **By cursor.** A returning member names the last position it holds; the server sends what
    follows in turns of at most 256 positions, releasing the group's lock between turns, and
    marks the member resumed only in the last turn, under the lock, so a broadcast positioned
    between turns is read from the log by a later turn and nothing is missed or reordered. The
    cursor is kept with the member's stored group state.
  - **Gaps.** A member that receives a position past one it has not seen holds it (at most 256)
    and fetches the gap (`FetchRange`); nothing is handed on out of order.
  - **Trimmed.** Positions older than the log keeps are named: the member's channel receives
    `OrderBroken { reason: Trimmed { earliest } }` and `Trimmed`, then the log from `earliest`.
  - **Turned on later.** `GroupChannelSendHalf::enable_replay(limits)` (owner only) starts the log
    at the next position with `ReplayEnabled`, which every member receives at that position;
    numbering has no gaps from `GroupOrderInfo::since`.
  - **Membership is positioned.** In a replay group, joins, leaves, kicks and ownership changes
    are positioned like messages. A joiner's `Welcome` says where it joined
    (`GroupOrderInfo::joined`); `GroupChannelSendHalf::order()` reads the group's order, its
    limits included.
  - **Chain head.** Every position of a replay group carries `chain`, and a fetch's answer carries
    the log's head.
  - At most once per process run, as before: a consumer that keeps state across its own
    restarts must be idempotent by `position.seq`.
- **A server chooses whether transient accounts are allowed.** A transient account is a session
  with its own CID that the server never persists and that has no password
  (`AuthenticationRequest::transient`, `ServerConnectionSettingsBuilder::transient`).
  - `NodeBuilder::with_transient_accounts(bool)` says it on the builder. Without the call they
    are allowed, as before: a deliberate default, approved for the product, not a fallback.
  - The option sets the one field the protocol reads, `ServerMiscSettings::allow_transient_connections`.
    With `with_server_misc_settings` as well, `false` wins whatever the settings hold, and `true`
    against settings that say `false` fails the build with `ErrorCode::NodeTransientAccountsConflict`.
    A peer given the option fails the build with `ErrorCode::NodeTransientAccountsNotServer`.
  - **A refusal is named.** A server that disallows them now answers a transient request with
    `ErrorCode::PasswordlessUnsupported` (code 123) in its registration FAILURE, so
    `NodeResult::into_result` (and every `connect`) returns that code instead of a `Generic` error
    whose text says so. The message is now "This server does not allow transient accounts". No
    protocol change: every peer the version gate admits reads coded refusals.
  - Docs say "transient account" where they said "passwordless" or "anonymous".
- **Resume credentials: signing in again without the account's factors.**
  - **Asking.** A full sign-in asks for one with `SignInFactors::with_resume_lifetime`; the
    connection carries it (`CitadelClientServerConnection::resume`) with the moment it expires
    (`ResumeCredential::valid_until_utc`, Unix milliseconds, UTC). `SignInFactors::resume` signs
    in with it: no password and no security-key touch.
  - **What it is.** The device draws an ML-KEM-1024 key; the server answers with a grant, an
    HMAC-SHA3-256 over the account, the grant's times, a hash of the account's sign-in state and
    the device key's fingerprint, under a key derived from the tenant's OPRF seed. To resume, the
    server checks the grant against itself and the account's record, then challenges the device
    key as it challenges any factor. It stores nothing for a grant and keeps no list of them.
  - **The server's limit.** `PqAuthServerSettings::with_resume(ResumePolicy::new(max))`. There is
    no default: a server without a policy issues and honours none. The challenge tells the client
    the maximum, the client asks for no more, and the server grants no more whatever is asked. A
    maximum lowered later shortens the grants already issued.
  - **Refusals, by name.** `ErrorCode::ResumeCredentialExpired` past the expiry (the client
    refuses its own expired credential before anything is sent; the server refuses one
    regardless). `ErrorCode::ResumeCredentialRevoked` once the account's password, policy or set
    of keys has changed. A forged or altered grant, or one without its device key, is an ordinary
    `PqSignInFailed`.
  - **Never renewed.** A sign-in with a credential is given no new one, and a recovery session is
    given none.
  - **A session's own change.** `SignInManagementExt::change_sign_in` sends the device's
    credential with the change and gets it back bound to the account as the change leaves it,
    expiring when it always did.
  - `FactorKind::ResumeKey` is exported by `@avarok/citadel-protocol-types` (0.15.2).
- **A refused connect is named by its code.** A connect FAILURE carries its `ErrorCode`, and
  `NodeResult::into_result` rebuilds the error under it, as a refused registration already was;
  `ConnectFail::error_code` holds it. A wrong password is `PqSignInFailed`, not a `Generic` error
  whose text says so.
- **Protocol 0.12.6.** Sign-in messages and connect STAGE0 changed layout, so a node takes part
  only with nodes at 0.12.6 or later.
- **Group state that outlives the session, and the account's device.**
  - **Local state.** A client keeps each ordinary group's TreeKEM state in its account store
    (`peer::group_state_store`). A returning session resumes it (`ResumeMembership`,
    `ResumeOwnership`) instead of rejoining.
  - **Replay on return.** The server replays, oldest first, what it held for the member while it
    was away, then marks the end of the replay (`Resumed`). One lock orders every group fan-out
    against a replay.
  - **Sealed copy at the server.** The state is also kept at the server, sealed under the
    account's RE-VFS key (`RevfsKeySource`, derived from the recovery or identity seed;
    `peer::group_backup`). An account recovered on a new device with its phrase resumes its
    groups and reads what was sent while it was away.
  - **Leaf replacement.** It then replaces its leaf, so the device it left reads nothing from the
    owner's next epoch on.
- **Group sends are answered per member.** `MessageResponse::delivery` is a `GroupDelivery`:
  - `Relayed` lists the members it reached now, the members it is held for, and each member it did
    not reach, with the reason (`NotDelivered::{Offline, BacklogFull, Unreachable}`);
  - `NotRelayed` says why it reached no one.
- **Bounded group backlogs.**
  - `NodeBuilder::with_group_mail_limits(GroupMailLimits { max_age, max_messages, max_bytes })`
    sets what a server holds per away member and group. Without it a server holds
    `GroupMailLimits::default()`: 7 days, 1000 messages, 16 MiB.
  - `MessageGroupOptions::retention` asks for less than `max_age`, never more.
  - A message past a member's cap is not held for that member, and the sender's `GroupDelivery`
    says so. Group control is always held.
- **Groups tell the application how they end and come back.**
  - `GroupBroadcast::Disconnected { key, reason }` carries a `GroupEndReason`: `ClosedByOwner`,
    `Removed`, or `HierarchyOwnerGone` (a command hierarchy ends when its owner leaves; its ranks
    are the owner's alone, so the members may start a new group).
  - `GroupBroadcast::Restored { key, source }` is told once per group when a session gets it back:
    `GroupStateSource::{ThisDevice, Backup, Rejoined, Refounded}`.
  - `GroupDelivery`, `NotDelivered`, `NotRelayed`, `GroupMessageRefusal`, `GroupEndReason` and
    `GroupStateSource` are exported by `@avarok/citadel-protocol-types`.
- **An owner restored from the account's backup replaces its own leaf.** A Commit with an
  `Update` proposal replaces the leaf's KEM and signing keys; the epoch it leaves stays readable
  for the other members. Every commit now replaces the committer's signing key with its KEM key
  (`UpdatePath::leaf_sig_public`).
- **A group passes to its highest-cid member when its owner leaves, closes it or deletes its
  account.** The server records the successor at once, whether or not it is online, and the group
  keeps relaying: the owner is not needed for that. A successor that was away takes over when it
  resumes, from the state it kept: it reads everything held for it, then commits the departed
  owner out (`Resumed` carries the group's owner and members). Nothing held for anyone is
  dropped. An owner that is only offline, however long, is not succeeded. A command hierarchy
  ends with its owner instead (`HierarchyOwnerGone`).
- **Group rows are keyed by group id** (`<creator cid>-<mgid>`, under the owner's account) and move
  with ownership, so a group outlives its creator's account. A row in any other format is refused
  by name at startup.
- **Group traffic is handled in the order it arrived.** A session's group broadcasts are handled
  one after another, on the server and on every member, so one sender's messages reach every
  member in the order it sent them.
- **Group messages are signed by their sender.** Each leaf carries an ML-DSA-65 key derived from
  its leaf secret, and every application message and hierarchy frame is signed under it.
  - A member delivers a message only when its signer is the sender the server relays, and opens
    each message once (a replay window per epoch, sender and incarnation).
  - The server relays a group message as from the session that sent it, and refuses one from a
    non-member (`GroupMessageRefusal::NotAMember`).
  - A state read back sends under a fresh incarnation, which is part of the message key, so no
    message key is used twice.

- **P2P key exchanges signed by each account's identity key.** Each end signs its stage of a P2P
  key exchange (the initiator its Stage0, the responder its Stage1) with its account's ML-DSA-65
  identity key, over a transcript naming both CIDs, the connection id, the digests of the stages
  as their senders wrote them, and the signer's role (`proto::peer::kex_auth`). The other end
  checks the signature, then the key against the one pinned for the peer. A node gets the keys and
  the pins from the application through the `P2pKexIdentity` port
  (`NodeBuilder::with_p2p_kex_identity`); a node given none signs and checks nothing. A peer seen
  first is pinned; a stage signed by another key is refused (`P2pKexPeerKeyChanged`) and reported
  to the port, and the pair connects once the application pins the presented key; an unsigned
  stage from a pinned peer is refused (`P2pKexSignatureMissing`); a stage that does not verify is
  refused (`P2pKexSignatureInvalid`). A peer with no pin and no signature (an older node, an
  account with no identity key) connects as before. `PeerChannel::peer_kex_identity()` reports
  `Signed { identity_key }` or `Unsigned`. Wire: `PeerSignal::Kex` gains an appended `auth` field,
  ignored by older nodes; gate `P2P_KEX_SIGNED_SINCE` (0.12.4, the shared bump).
  `KernelExecutorArguments` gains `p2p_kex_identity`.
- **P2P path outcomes.** Every background upgrade attempt of a peer connection reports a
  `PathAttemptOutcome`: the attempt number, the plan, the path it attached (`Direct`, `Turn` or
  `ServerRelay`), and every stage (`Coordination`, `Direct`, `Turn`) with its time and, for each
  that did not connect, a typed `StageFailure` (e.g. `NatIncompatible`, `NotConfigured`,
  `PunchFailed`, `AllocationFailed`, `Timeout`), plus the NAT class of both peers (`NatClass`, no
  addresses). Read it from `PeerChannel::path_outcomes()` / `P2pPathCell::last_outcome()`, or from
  the new unsolicited `NodeResult::PeerPathOutcome` event, one per attempt. Measurement only:
  connection establishment is unchanged.
- **Traffic counters by path and class.** Every peer connection counts the bytes it sends and
  receives on each path: `PeerChannel::path_bytes()` / `P2pPathCell::bytes()` return a
  `PathBytesSnapshot` (`direct`, `turn`, `server_relay`, each a `ByteCount { tx, rx }`) covering
  every route the connection has had. Every node counts its traffic by class:
  `NodeRemote::traffic()` returns a `NodeTrafficSnapshot` (`direct`, `turn`, `relayed_p2p`,
  `client_server`, `group_broadcast`). On a server, `relayed_p2p` is the P2P traffic it forwards
  between its clients, told apart from client-server and group-broadcast traffic by each packet's
  header only, never its payload. Counters are monotonic atomics; reading them takes no lock.
  They count Citadel packet bytes (a P2P route's UDP channel datagrams included), not the
  framing QUIC or TURN add around them; client-server UDP is not counted.
- **Path policies** (`citadel_types::proto`, re-exported from both preludes). A `PathPolicy` is a
  server's path precedence: exactly one `PathRule { kind, enabled, attempt_timeout, cost_weight,
  classes }` per `PathKind` (`Direct`, `PeerRelay`, `Turn`, `ServerRelay`), in order, plus the
  `PathClasses` (`Control`, `Msg`, `File`, `Media`) no path may carry. `PathPolicy::new(rules,
  denied)` refuses, with a typed `PathPolicyError`, a policy that misses or repeats a kind, sets an
  attempt timeout outside 1–60 s, leaves the server relay disabled or without `Control`, enables a
  rule after the server relay, leaves a class with no enabled path without denying it, or denies a
  class a path still carries. There is no `Default`. A policy read off the wire is validated again.
  `effective_plan(policy, a, b, PairFeasibility)` narrows a policy to one peer pair from both
  peers' `PathOffer`s (`PathRestrictions`, TURN readiness), NAT feasibility and forwarder
  availability, symmetrically, into an `EffectivePlan`.
- **Servers stamp each peer pair's path plan; both peers execute it.** Each peer key exchange
  carries both peers' `PathOffer`s (a `TurnPolicy::RelayOnly` TURN config refuses Direct and
  PeerRelay; holding any TURN config is TURN readiness), and the server relaying it stamps the
  pair's `EffectivePlan`: its policy narrowed by both offers and by the pair's NAT compatibility.
  Both peers then try the planned paths in policy order, each for its rule's `attempt_timeout`,
  instead of the fixed 30 s per stage; retries and hysteresis are unchanged. A pair with either
  peer, or the server, below `PATH_POLICY_SINCE` gets no plan and plans exactly as before. The
  stamped `forwarder` is always `None` until PeerRelay exists. `PathPlanKind` gains
  `TurnThenDirect`, for a policy that puts TURN first.
- **Class gating.** A connection with a stamped plan carries on each path only the classes the
  plan gives it (`ClassGates`, read with `P2pPathCell::class_gates()` / `permits(class)` and
  `PeerChannel::path_permits(class)`). Refused with `ErrorCode::PathClassDenied` where the current
  path may not carry the class: a message (`PeerChannelSendHalf::send`), a file transfer to the
  peer, and a `MediaEndpoint` (so a policy that keeps media off the server relay refuses the call
  instead of relaying it). Key exchange and signalling always ride the server relay. Without a
  stamped plan every class rides every path, as before.
- **Ephemeral groups and per-group message limits.** `MessageGroupOptions` gains `ephemeral`
  and `limits`, both off by default (groups behave exactly as before). The server of an
  `ephemeral` group relays its broadcasts (messages, member changes) only to members online at
  the time and mails none to an offline member. A group created with
  `limits: Some(GroupMessageLimits::new(max_message_bytes, max_messages_per_second)?)` has each
  message held to them by its server: one whose relayed ciphertext exceeds the size cap, or past
  its sender's rate in a one-second window, reaches nobody, and its sender's group channel
  receives `GroupBroadcast::MessageRefused { key, refusal }` with a typed `GroupMessageRefusal`
  (`TooLarge { bytes, max_bytes }`, `RateLimited { max_per_second }`). A sender below
  `GROUP_RELAY_OPTIONS_SINCE` (0.12.2) gets `MessageResponse { success: false }` instead. A client
  refuses to create a group with either option on a server below that version
  (`ErrorCode::GroupRelayOptionsUnsupported`), which would ignore them. Both options are stored in
  the group registry. The server's mailbox byte map
  is now public as `PEER_MAILBOX_MAP`; it remains unbounded.

### Changed

- **Passwords may be up to 64 bytes** (`citadel_user`): `MAX_PASSWORD_LENGTH`, and so
  `CredentialRequirements::default()`, rises from 17 to 64. The minimum stays 7, and every
  password valid before is still valid. A password is pre-hashed with SHA3-256 before Argon2id
  or the post-quantum OPRF, so no stored or wire format changes.

### Fixed

- **Two peers that connect to each other at the same moment no longer time out now and then.** On a
  server built with `multi-threaded`, the accept could reach a peer before the server had recorded
  the pair's route. The peer's first key-exchange message was then dropped, and both sides failed
  after 60 s with "P2P connection timed out". The server now records the route first. Only the
  server needs the update.
- **A RE-VFS object of more than one group opens again from a node that kept it on disk.** The
  file backend sent a stored object back in groups of 3 MiB, the length of a plaintext group; a
  sealed group is longer, so none matched what its owner had sealed and the read failed with "a
  RE-VFS group failed to open". It now sends the sealed groups, whose length it works out from
  the metadata beside the object, so objects stored before this open too. Only the node holding
  the object needs the update. An object pushed with a custom group size is still cut at the
  default: its metadata does not name the size.
- **A group message sent as its session ends is reported.** The session's shutdown drain read
  its closed queue empty while a send that had its place was still writing; that send returned
  `Ok` and its message went nowhere. The drain now waits for it, and the sender receives
  `MessageResponse { NotRelayed(SessionEnded) }` as for any message its ended session could not
  carry.
- **Groups: a member's sends are paced by the server's answers, so a join is not left waiting
  behind them.**
  - The server handles one session's group broadcasts in the order they arrived, and a
    member's acknowledgement of a Commit comes after every message it sent before it. A joiner's
    Welcome waits for that acknowledgement. Nothing limited how many messages a sender could
    queue ahead of it, so a busy member could keep a joiner waiting longer the faster it sent.
  - Now a session may have at most `GROUP_SEND_WINDOW` (32) group messages written to the server
    and not yet answered. `GroupChannelSendHalf::send_message` and `send_message_with_id` wait
    for a place beyond that, and an answer (`MessageResponse` or `MessageRefused`) frees one. A
    message that is never written frees its place at once. When the session ends, a waiting send reports the message
    undelivered (`NotRelayed::SessionEnded`), as before.
  - **Behaviour change.** A session's group sends are limited to 32 per round trip to the server:
    about 320 a second at 100 ms. A burst of more than 32 messages waits about one round trip
    for each further 32. The window is per session, across all of its groups, and places go to
    senders in the order they asked. A sender with many small operations should put several in
    one message.
  - The bound: a member's acknowledgement of a Commit is handled after at most 32 of its own
    group messages, and the relayed Commit reaches the member after at most 32 answers.
- **A file transfer no longer stalls when its first answer comes back at once.** The sender sent
  a group's header before registering the group, and both steps run under the same read lock,
  so an answer read in between found nothing ("header ack ... does not map to a transmitter
  container"), was dropped, and the transfer waited forever. The group is now registered before
  its header is sent; the FILE_HEADER is sent after its record too.
- **A transfer that stops being answered fails, by code, at both ends.**
  - `ObjectTransferStatus::Failed(TransferFailure { code, message })` names a failure by its
    `ErrorCode`; `ObjectTransferHandler::transfer_file` and `receive_file` return that code.
    `Fail(String)` stays for the paths that still report text only.
  - `ErrorCode::FileTransferStalled` (666): the other side stopped answering a group.
  - The sender fails a group whose header goes unanswered for
    `timing::FILE_GROUP_HEADER_ACK_DEADLINE` (15 s, counted while no earlier group of the session
    is in flight), checked every `timing::FILE_GROUP_CHECK_PERIOD` (1 s), so it is reported within
    `timing::FILE_GROUP_HEADER_UNANSWERED_FAILS_WITHIN` (16 s). Before, such a group was never
    checked at all.
  - An answered group that falls silent is held to the receiver's rule (silent for
    `GROUP_EXPIRE_TIME_MS` on a silent session, or ten times that on any session). Before, a busy
    session kept it forever.
  - The receiver, reclaiming a silent group, fails its handle with the same code instead of
    ending its stream with no verdict.
- **Account layer** (`citadel_user`):
  - Registering two accounts as peers on the server takes one account lock at a time, so two
    registrations of the same pair in opposite orders always finish; registering an account as
    its own peer is refused with `ErrorCode::PeerRegisterSelf`.
  - Deleting an account removes it from its peers for good: the filesystem and OPFS backends
    re-save each surviving peer (previously the deleted CID came back after a restart) and remove
    the account's `virtual/<cid>` directory; every backend drops the values survivors stored about
    the account (SQL: the `post_cid_delete` trigger, plus `post_cid_delete_bytemap` on MySQL).
  - A password is accepted at login exactly as it was registered: registration and every login,
    legacy and post-quantum, ignore surrounding whitespace through one rule
    (`ProposedCredentials::password_transform`). Previously a password registered with a leading
    or trailing space was always refused.
  - The SQL backend no longer reads a `LOCALHOST_TESTING` environment variable; only the
    `localhost-testing` feature shrinks its pool.
- **Argon2 profile** (`citadel_crypt`, `citadel_user`): the default parameters are the same in
  every build (they were 1 MiB / 1 pass under `debug_assertions`, and stored with each account);
  a node that wants cheaper hashing passes `NodeBuilder::with_server_argon_settings` explicitly.
  A floor (`ARGON_FLOOR_*`, OWASP's 19 MiB / 2 passes / 1 lane; `ArgonSettings::meets_floor`)
  is checked at each legacy login: a stored hash below it is replaced, after it verified, by one
  under the server's settings (`AccountManager::verify_legacy_login`), when those meet the floor.
  `KsfParams::FLOOR` reads the same constants.

### Breaking

- **Protocol 0.12.7.** Group messages and Commits reach members inside `GroupBroadcast::Ordered`;
  `GroupBroadcast::Message` and `MessageResponse` gained fields, and `MessageGroupOptions` gained
  `replay`. Messages held for an away member by an earlier release are not delivered: they were
  kept by the time they were held, and a group's order replaces that.
- **`GroupChannel::new` is crate-private.** Channels come only from the session that opens them,
  which now hands each one the session's send window.

- **Groups (protocol 0.12.5; older nodes are refused by name).**
  - **Delivery reports.** `MessageResponse { success }` is now `MessageResponse { key, delivery }`.
  - **Leaving is explicit.** Dropping a `GroupChannel` (or its receiving half) no longer leaves
    the group: it closes the channel on this node only, and the member stays in the group, as the
    owner if it was one. A crash, reconnect or dropped handle never hands a group away. Leave with
    `GroupChannel::leave()`. A group whose channel was dropped reaches the kernel as
    `GroupEvent`s; a restore opens a new channel.
  - **Group lifecycle.** `GroupBroadcast::Disconnected` gains `reason: GroupEndReason`; new
    `GroupBroadcast::Restored`. TreeKEM: `Proposal::Update`, `UpdatePath::leaf_sig_public`.
  - **Group configuration.** `NodeBuilder::with_group_mail_limits` (optional, defaulting to
    `GroupMailLimits::default()`). `MessageGroupOptions` gains `retention`.
  - **Message API.**
    - `GroupState::decrypt_message` returns an `OpenedMessage { sender_cid, plaintext }`;
      `GroupCgkaState::decrypt_message` returns `(sender, plaintext)`.
    - `AppCiphertext` gains `signature` and `incarnation`.
    - Signatures add about 3.3 KB to each group message, which counts toward the group's caps.
  - **Wire.**
    - `RestoreMembership`, `RestoreOwnership` and `Welcome` carry `tree`.
    - New `ResumeMembership`, `ResumeOwnership`, `Resumed { key, owner, members }`, `KeepState`,
      `FetchState` and `KeptState`.
    - `InboundGroupMessage` has no `sender`: the server sets it.

- **Sessions default to ML-KEM-1024, and nothing else defaults a KEM.** `KemAlgorithm`,
  `CryptoParameters` and `SessionSecuritySettings` no longer implement `Default`, and
  `ConstructorOpts` takes its `CryptoParameters` rather than an `Option`. The one default is
  `DEFAULT_SESSION_CRYPTO_PARAMS` (AES-256-GCM, `MlKem1024Fips203`, no signature), applied by
  `SessionSecuritySettingsBuilder` and `default_session_security_settings()`, both in the proto and
  SDK preludes. A sum of algorithms builds `CryptoParameters` only once it names a KEM
  (`KemAlgorithm::X + EncryptionAlgorithm::Y`, or `EncryptionAlgorithm::Y + KemAlgorithm::X`);
  `From<EncryptionAlgorithm>` and `From<SigAlgorithm>` are gone, and
  `CryptoParameters::new(encryption, kem, signature)` names all three. Both ends take the suite
  from what the initiator sends. Accounts keep the suite they registered with.
- **The round-3 KEM is removed.** `KemAlgorithm::MlKem` (Kyber768-90s through `kyber-pke`) and
  `KemAlgorithm::is_libcrux` are gone; the KEMs are `MlKem768Fips203` (1) and `MlKem1024Fips203`
  (2). `0` is unassigned: `KemAlgorithm::try_from(0)` and a `CryptoParameters` byte naming it are
  refused with `CryptoParamEnumCastFailed`. `kyber-pke` and `pqc_kyber` are no longer
  dependencies. The TypeScript `KemAlgorithm` lists the two FIPS 203 KEMs.
- **`MlKemHybrid` runs on every KEM.** `EncryptionAlgorithmExt::max_ciphertext_len` takes the
  session's KEM and bounds the real length (plaintext included) by less than one scramble block;
  `plaintext_length` returns `None` for the hybrid scheme, whose body is padded.
  `get_max_packet_size` and `generate_scrambler_metadata` take `CryptoParameters`.
- **RE-VFS runs on every KEM.** `ErrorCode::RemoteRevfsRequiresKyber` is no longer returned.
- **TreeKEM keys every tree on ML-KEM-1024 alone.** A `KeyPackage` is its `leaf`, keyed on
  ML-KEM-1024. `suite_of` and `suite_of_ciphertext` refuse any other KEM by name, and a key
  package, an added leaf or a path key of another KEM is refused before it changes the group.
  `Proposal::Add` carries the inserted `leaf: LeafNode`. `kem_keypair_from_seed`,
  `kem_encapsulate` and `kem_decapsulate` name their suite; `node_keypair_from_path_secret`,
  `hpke_open`, `generate_update_path`, `HierarchyScheme::node_keypair`, `DheEnvelope::seal` and
  `HierarchyMember::seal_message` take none.
- `BackendType` no longer implements `Default`. Use `BackendType::platform_default()`, which
  returns `ErrorCode::BackendHomeDirUnavailable` instead of panicking when there is no usable home
  directory; `NodeBuilder::build` returns that error when no backend is set.
- `NodeResult` has a new variant, `PeerPathOutcome`; an exhaustive `match` on `NodeResult` needs
  an arm for it (a wildcard arm already covers it).
- `PlatformOps::p2p_hole_punch` resolves to an `AttemptReport` instead of `bool`.
- **A server requires a path policy.** `NodeBuilder::with_path_policy(PathPolicy)` is required
  for `NodeType::Server`; `build` fails with `ErrorCode::NodePathPolicyMissing` without it, and with
  `NodePathPolicyNotServer` when a peer sets one. There is no default policy. The server sends its
  policy to each client in connect SUCCESS (clients and servers at `PATH_POLICY_SINCE` = 0.12.2;
  `PATCH_VERSION` is now 2): it arrives as `ConnectSuccess::path_policy` and
  `CitadelClientServerConnection::path_policy` (`None` from an older server). Migration: build each
  server with an explicit policy, for example every `PathKind` in `PathKind::ALL` order, enabled,
  30 s attempts, `PathClasses::ALL`. `ServerOnlySessionInitSettings` gains `path_policy`, and
  `ConnectSuccess` / `CitadelClientServerConnection` gain `path_policy` (struct literals and
  exhaustive patterns need it).
- `MessageGroupOptions` gains `ephemeral: bool` and `limits: Option<GroupMessageLimits>`; a struct
  literal needs both (or `..Default::default()`). `GroupBroadcast` gains `MessageRefused`; an
  exhaustive `match` needs an arm for it.

- **STUN servers are required configuration.** The built-in list of public STUN servers is gone.
  Every node must call `NodeBuilder::with_stun_servers` with at least three distinct `host:port`
  endpoints; `build` fails with `StunServersError::Missing`, `TooFew`, `Duplicate` or `Unparseable`
  otherwise. Previously an absent list silently used third-party servers, and any list of exactly
  three strings was accepted unchecked. Migration: pass the servers your deployment uses, e.g.
  `.with_stun_servers(["stun1.example.com:3478", "stun2.example.com:3478", "stun3.example.com:3478"])`,
  or parse an operator-supplied list with `"a:3478,b:3478,c:3478".parse::<StunServers>()?`.
  - `citadel_wire`: `NatType::identify`, `NatType::identify_timeout` and
    `NatType::get_reflexive_addr` take `&StunServers`; `HolePunchConfigContainer::new` no longer
    takes STUN servers, and `EndpointHolePunchExt::begin_udp_hole_punch` /
    `UdpHolePuncher::new{,_timeout}` take them instead.
  - `citadel_proto`: `KernelExecutorArguments::stun_servers` is a `StunServers`.
  - `citadel_sdk`: `BrowserConnection::new` takes the node's `StunServers`. On WASM the entries are
    handed to the browser's ICE agent as `stun:` URLs.
