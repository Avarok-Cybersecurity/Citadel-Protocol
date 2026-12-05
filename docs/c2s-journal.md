# The C2S journal

A managed C2S session outlives the stream it runs on: when the stream dies, the server holds
the session and the client heals the path and reattaches (`citadel_proto::proto::link::reattach`).
The journal makes the reattached session whole. Every frame either end wrote to the dead
stream but the other end never read reaches it over the new stream, once and in order.
Without that, the session carries on with a hole in it. A message is lost, an ordered
channel waits forever for it, or the two ends end up a key version apart because a rekey
frame was lost.

Code: `citadel_proto/src/proto/link/journal/`. Policy: `citadel_link::JournalPolicy`.
Tests: `citadel_sdk/tests/it/the_c2s_journal_resends_what_a_cut_lost.rs` and
`an_unresumable_session_signs_in_afresh.rs`.

## Where it sits: frames, not messages

The journal works on the primary stream's frames: each length-prefixed packet the writer
takes from the session's outbound queue, before header obfuscation. It does not work on
group-level messages.

- **Everything the stream carried is covered.** That includes application messages, rekey
  frames (`AliceToBob`, `BobToAlice`, …), peer commands, the login's `SUCCESS_ACK`, and the
  frames of **relayed P2P** traffic. A relayed P2P message crosses two C2S hops, and a
  group-level journal at the endpoints cannot see the hop that died. A server's writes to a
  client whose stream died are lost on the server's side of the link, and only a journal in
  the server's own writer can send them again.
- **Frames are sent again as they were first sealed.** They never reached the other end, so
  its anti-replay window has not seen them, and its ratchet still holds the key version they
  were sealed under. The window keeps 1024 positions, and the journal's bound sits far
  inside it (below).
- **No sequence number crosses the wire.** Both ends count frames per session, across every
  stream it runs on. The sender counts each frame its writer takes
  (`LinkJournal::record`); flush barriers are not frames. The receiver counts each frame its
  reader passes on, in arrival order (`Inbound::count`), not counting the obfuscator's key
  packet. Frame *n* of the session is the *n*-th of both counts. The stream is ordered and
  reliable while it lives, and a dead stream loses a suffix of what was written, never a
  middle frame, so the counts are sequence numbers.

### The reseal alternative

Resealing lost messages under the current ratchet at group level, as the P2P `DirectJournal`
does, was accepted as an alternative if the rekey case converged. It was not chosen, for
three reasons:

1. It cannot cover relayed P2P or server-originated frames (see above).
2. A rekey frame cannot simply be resealed and replayed: it belongs to a round whose state
   machine may have moved on.
3. Resealing needs per-message-type knowledge in the journal. Frames need none.

The rekey case converges by construction. A rekey frame is an ordinary frame, so if it was
lost it is resent and its round finishes on both ends, as the
`a_rekey_frame_lost_with_its_link_lands_on_both_ends` test shows. The one case where a
resend cannot converge is a round that one end *abandoned* while the link was down. That
case is refused (see "Rekey rollback" below).

## Bounds (PCND)

`JournalPolicy { max_frames, max_bytes, ack_every }` is part of `LinkPolicy`, with no
defaults. `LinkPolicy::validate` rejects zero bounds and an `ack_every` above `max_frames`.

| | production | tests (`test_policy`) |
|---|---|---|
| `max_frames` | 8192 | 64 |
| `max_bytes` | 32 MiB | 1 MiB |
| `ack_every` | 64 | 8 |

Past either bound, the journal drops its oldest frames. Writing never blocks on the
journal, so a slow or dead peer cannot stall the session. The price is that a reattach
needing a dropped frame is refused, and the client then signs in afresh (see "Overflow").
8192 frames at an `ack_every` of 64 means a live link keeps at most a few dozen frames. The
bound only fills during an outage, which at typical rates is minutes of traffic.

## Acknowledgements

Every `ack_every` frames, the receiver sends its count back as a `KEEP_ALIVE` whose
`cmd_aux` is `LINK_ACK` (3) and whose `context_info` is the count (`journal::ack`). The
other existing keep-alive `cmd_aux` values are `PROBE` (1) and `PROBE_REPLY` (2). The
acknowledgement is cumulative, sealed under the C2S ratchet like any keep-alive, and
validated before it is read. It trims the sender's journal. It is not journaled itself:
a lost acknowledgement is covered by the next one, or by the count a reattach carries.

## The reattach

The reattach frame binds, in its sealed proof:

- `received`: the client's count of frames received;
- `resend_floor ..= sent`: the counts the client can send again after;
- `rekey_abandoned`: set when a rekey round was abandoned on the client since the dead
  stream started.

The steps:

1. **Client.** The client fences the dead stream, so its count is final, then sends the frame
   (`resume::client_journal`).
2. **Server** (`resume::server_resumes`, after the proof opens). The server checks three
   things. Its own journal must still hold every frame after the client's `received`. Its own
   count must lie in the client's `resend_floor ..= sent`. And neither end may have abandoned
   a rekey round. If all hold, it fences the stream the session ran on (the dead one, or a
   half-open one the reattach displaces), answers `Reattached { latest_version, received }`
   with its final count, and arranges to resend every frame after the client's `received`.
3. **Both.** The new stream's writer first writes the frames after the other end's count,
   as first sealed and not recorded again, then carries on from the queue
   (`StreamJournal`). A frame the old writer took after the fence is recorded, and goes out
   over the new stream as part of that resend.

**De-duplication is structural.** Each end resends from exactly the other end's count, so
no frame the receiver counted is sent twice. A resend that started one frame early would be
refused by the receiver's anti-replay window, but still counted, and every later count would
be off by one. The two-cut test catches that: after the second cut, the off-by-one resend
skips a message.

**Fencing.** A reader whose stream was fenced counts and handles nothing more, and a fenced
writer writes nothing more. This matters on the server when a reattach displaces a
half-open stream. Frames still arriving on the old stream must not be counted after the
count was reported, or the client's resend would skip them.

## Overflow → fresh sign-in

If the server's journal no longer holds a frame the client lacks, or the client's no longer
holds one the server lacks, the server refuses with `ReattachRefusal::JournalOverflow`. It
also ends the session, because a held session would refuse the client's next sign-in. The
client reports `HealStep::Refused { reason: JournalOverflow }` (`NodeResult::LinkHeal`), the
heal ends, and the application signs in afresh, as it did before managed links.

## Rekey rollback

A rekey round that fails short of its end (`RekeyMessageTimeout` after the 60s wait for its
next frame, or any other round error except the manager's own shutdown) is reset on that
end. The other end may still finish it, especially once a reattach resends the round's
frames, and then the two ends are a key version apart.

Each ratchet manager counts its abandoned rounds (`RatchetManager::abandoned_rounds`), and
each stream records the count it started with. If either end abandoned a round since then,
the server refuses with `ReattachRefusal::RekeyAbandoned` and ends the session. The client
signs in afresh, and the new login's key exchange puts both ends on one fresh ratchet. That
is how a rekey that cannot land on both ends is rolled back on both.

A round still in flight at the cut is not abandoned. Its frames are resent and it finishes
on both ends.

## Versioning

- `PATCH_VERSION` 10 and `LINK_JOURNAL_SINCE = 0.12.10`. A session is held for a reattach only
  when both ends journal: the ledger is switched off (`LinkLedger::off`) when the peer's
  protocol version is older, and `swap::hold_for` requires it to be on. With an older peer, a
  dropped session ends, and the client signs in afresh exactly as before managed links.
- The reattach frame's magic moved from `citadel-reattach` to `citadel-reattac2`, because its
  binding grew. A 0.12.9 client's frame is recognised by its old magic and answered, under
  that magic and in its own encoding, with `Refused(NotHeld)`. The old client falls back to
  a fresh sign-in at once instead of waiting on an answer it cannot read
  (`frame_v1_tests.rs`).
- A legacy node (`LinkManagerMode::Legacy`) has no ledger and journals nothing.
- In practice a 0.12.9 agent never runs against the journal. Each patch release raises
  `version_gate::OLDEST_PEER_PROTOCOL_VERSION` to itself, so a 0.12.10 server refuses a 0.12.9
  node by name (`ProtocolVersionUnsupported`) at its first handshake. The workspace UI tells
  that agent's user to update it rather than report an outage: 0.12.10 is on its
  `PROTOCOL_STEPS_WITH_AN_UPDATE_NOTICE`, and the workspace server's
  `a_protocol_step_ships_with_its_update_notice` holds a server build to that list. The v1
  reattach answer covers only the window before that refusal: a 0.12.9 client whose session
  was held by a server that has since been upgraded, and which tries to reattach rather than
  sign in.

## What it does not cover

- **P2P direct routes.** These keep their own group-level `DirectJournal`, which reseals.
  Only P2P traffic relayed through the server rides the C2S journal.
- **UDP.** UDP is best-effort by design.
- **A server restart.** The journal lives in memory with the session. A restarted server
  holds nothing, and the client signs in afresh.
