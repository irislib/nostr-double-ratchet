[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/mmalmi/nostr-double-ratchet)

# nostr-double-ratchet

> Main development is on [decentralized git](https://git.iris.to/#/npub1xdhnr9mrv47kkrn95k6cwecearydeh8e895990n3acntwvmgk2dsdeeycm/nostr-double-ratchet): `htree://npub1xdhnr9mrv47kkrn95k6cwecearydeh8e895990n3acntwvmgk2dsdeeycm/nostr-double-ratchet`

End-to-end encrypted messaging primitives for Nostr, implemented in TypeScript and Rust.

**How does NDR compare with Marmot / MLS?** See the
[protocol comparison](./MARMOT_COMPARISON.md) for differences in coordination,
membership, multi-device use, recovery, and scaling.

Reference integrations:
[`iris-client`](https://git.iris.to/#/npub1xdhnr9mrv47kkrn95k6cwecearydeh8e895990n3acntwvmgk2dsdeeycm/iris-client),
[`iris-chat`](https://git.iris.to/#/npub1xdhnr9mrv47kkrn95k6cwecearydeh8e895990n3acntwvmgk2dsdeeycm/iris-chat),
[`iris-chat-rs`](https://git.iris.to/#/npub1xdhnr9mrv47kkrn95k6cwecearydeh8e895990n3acntwvmgk2dsdeeycm/iris-chat-rs).
Used by [chat.iris.to](https://chat.iris.to). For command-line chat tooling,
use the `iris` CLI from the
[`iris-chat`](https://crates.io/crates/iris-chat) crate.

## Status

- 1:1 messaging via Double Ratchet over Nostr events
- Multi-device identity model (owner key + device keys) with AppKeys
- Invite and link flows for session bootstrapping
- Group messaging with sender keys and one relay publication per ordinary message
- High-level TypeScript `NdrRuntime`; dedicated Rust pairwise runtime and mobile UniFFI
- Full Rust AppKeys, linked-device, and group runtime lives in `iris-chat-rs`
- Cross-language TS/Rust interoperability tests
- Breaking changes are still possible while APIs settle

### Group receive persistence

A group/storage namespace needs one serialized writer. `GroupManager` serializes
its operations; direct `Group` callers must serialize their calls. Sharing one
namespace between live managers, browser tabs or processes needs an external
writer lock. The ratchet and pending-inbox caches are not a cross-tab database.

For durable delivery, use an idempotent `beforeConsume` callback that persists by
`outerEventId`. The callback runs before receive-state persistence. Pending
delivery acknowledgements let a restart finish interrupted state writes and
reclaim ciphertext after a failed deletion. A crash between callback completion
and the acknowledgement write can still repeat the callback. Storage and the
application callback are not one transaction.

The direct return-only batch API has an existing limitation: if a later callback
or storage operation throws, earlier consumed results cannot be returned from
the rejected Promise. The inbox cleanup fix does not make that API transactional.

Storage adapters must reject operational read, write, delete and enumeration
failures; a partial listing cannot establish inbox size. `LocalStorageAdapter`
continues to treat corrupt JSON as absent for legacy callers, but propagates IO
failures. The inbox rejects a listed unreadable row instead of counting it as
free space. Its per-group 16 MiB admission budget reserves acknowledgement space;
overflow is explicit and callers must retry after repair. The optional consumed
ID cache has 256 fixed slots and one-hour expiry, without extending expiry on
replay. Collisions, expired slots and failed cache IO fall back to normal
cryptographic processing; only complete authenticated IDs can match. The cache
stores a local group-to-public-event association, but no keys or plaintext.
It accelerates recent reconnect replay; it does not guarantee delivery.

Expired slots are swept on first receive after reopening and at most hourly
during receive activity. Physical deletion cannot run while the app is closed
or storage is unavailable. `await manager.removeGroup(id)` (also exposed by
`NdrRuntime`) confirms replay-slot erasure; failure rejects and is reported to
`onError`, and removal can be retried even after the group was detached. Direct
`Group` callers can `await group.clearReplayCache()`. `destroy()` preserves
storage for restart. Account erasure remains the host's job: stop its writer,
then erase its complete storage namespace, including these slots. This library
does not erase message history, keys or account storage on group removal.

The one-hour cache is for recent reconnects: a cold per-instance memory cache
failed the unchanged 90-second, 129-message rotation/restart gate on two hosted
CPUs, while persisted slots passed. Long-absent clients can use ordinary
cryptographic history recovery after expiry. The expiring implementation passed
the same replay workload twice in 54.4 and 51.9 seconds with all 129 messages.

Storage cost is a tradeoff. For 128 known-key receives, the supported adapter on
Node 24.22.3 file-backed Web Storage made 128 additional puts and wrote 21,632
additional serialized bytes. Two runs recorded 2.03–2.11 MiB of Linux process
block writes versus 0.51 MiB with an in-memory cache (about 1.5–1.6 MiB extra);
receive time was 24–27 ms
versus 20–22 ms. This measures that SQLite-backed Node environment, not browser
disk behavior. The cache retained 95–104 slots (16–18 KB) in those runs; its
absolute bound is 256 slots. Both public group removal and explicit group
namespace erasure were checked against the same adapter. Hosts must verify
their account-deletion flow erases the complete account namespace before adoption.

## Integration Modes

| Mode | Use it when | What it owns |
| --- | --- | --- |
| TypeScript `NdrRuntime` | You want the default TypeScript production path with one app-facing surface for direct messages, linked devices, and groups. | `AppKeysManager`, `DelegateManager`, `SessionManager`, and `GroupManager` in TypeScript. |
| Rust pairwise runtime / mobile FFI | You have one local identity and need forward-secure asynchronous direct messages without AppKeys, sibling-device sync, or groups. | Durable encrypted ratchet state, invite bootstrap, replay/skipped-key handling, expiring messages, and an acknowledged transport-action journal. Use `nostr-double-ratchet-pairwise` or `ndr-pairwise-ffi`. |
| Rust full protocol runtime | You need AppKeys authorization, linked devices, sibling sync, or groups. | Use [`iris-chat-rs`](https://git.iris.to/#/npub1xdhnr9mrv47kkrn95k6cwecearydeh8e895990n3acntwvmgk2dsdeeycm/iris-chat-rs), which builds on these core crates. |
| Rust `SessionManager` | You want deterministic multi-device routing and storage primitives, but your app owns relay/runtime wiring. | Session orchestration, routing decisions, storage-backed session state, and prepared sends/receives. |
| `Session` | You want the simplest 1:1 primitive and you already own invite/bootstrap, persistence, and transport. Good for negotiated 1:1 channels or other app-specific direct links. | Only the ratchet session state itself. |

Add-ons around those layers:

- `SessionGroupRuntime`: in TypeScript, attach the same group transport surface that
  `NdrRuntime` uses to an existing `SessionManager`.
- `GroupManager`: direct group transport helper if you want to wire group state yourself.
- `Invite`: handshake/bootstrap primitive when you build around plain `Session`.

Use TypeScript `NdrRuntime` when you want one concrete app-facing surface for:

- `setupUser(...)`
- `sendEvent(...)`, `sendMessage(...)`
- `sendReceipt(...)`, `sendTyping(...)`
- `sendChatSettings(...)`, `setChatSettingsForPeer(...)`
- `waitForSessionManager(...)` and `onSessionEvent(...)`
- `getGroupManager()` / `waitForGroupManager(...)`
- `onGroupEvent(...)`
- `upsertGroup(...)`, `removeGroup(...)`, `syncGroups(...)`
- `createGroup(...)`
- `sendGroupEvent(...)`, `sendGroupMessage(...)`

Use Rust `SessionManager` when you want to keep your own app runtime, but you do not want to
rebuild multi-device routing, device authorization, or session persistence yourself.

Use plain `Session` when you want the smallest possible surface for 1:1 messaging and you do not
need owner/device fanout, AppKeys-driven authorization, or runtime-managed group transport.
Build inner rumors with `messageBuilders` first; `Session` only encrypts/decrypts unsigned inner
events and does not own chat features such as reactions, typing, receipts, or expiration policy.

## Security Guarantees And Properties

### Confidentiality

- 1:1 payloads are encrypted end-to-end (NIP-44 + Double Ratchet).
- Group payloads are encrypted with per-sender sender-key chains.
- Relays can still observe outer-event metadata (timing, pubkeys, kind), not plaintext.

### Forward Secrecy And Recovery

- Double Ratchet gives forward secrecy for 1:1 sessions.
- After compromise of a current chain key, future secrecy recovers after fresh ratchet steps (assuming attacker no longer controls endpoints).
- Group sender keys rotate and are redistributed to handle membership and key changes.
- TypeScript group sends compare the current membership with the stored key-distribution recipients and rotate before sending if they differ, including after restart. Applications must apply authenticated roster updates before sending; a sender that has not learned about a removal cannot enforce it.
- Group repair retains recipient-scoped historical chain seeds so members and linked devices can recover missed key distributions after the sender advances. This deliberately trades forward secrecy under later compromise of those retained seeds for message recovery; it does not provide the same past-message protection as deleting every old chain seed. Repair remains limited to current members who were authorized recipients of the corresponding distribution.

### Author And Device Verification

- Outer Nostr events are signature-verified.
- Session/identity attribution is bound to authenticated session context and owner/device mappings.
- `ownerPubkey` claims are verified against AppKeys for multi-device identities.
- The latest AppKeys set is authoritative for device authorization; removing a device from AppKeys revokes it for future routing and owner-claim validation.
- Applications must not publish a reduced AppKeys set implicitly during startup/reopen. Publishing fewer devices should only happen for explicit device revocation or first-device bootstrap.
- Inner rumor `pubkey` is not trusted for sender identity decisions.
- Shared-channel group invite bootstrap requires signed inner payloads and owner/device consistency checks.

### Plausible Deniability

- Inner rumors are unsigned payloads transported inside encrypted channels.
- Recipients can verify a message came through an established secure session, but there is no strong non-repudiation proof for inner message authorship.

### Not Guaranteed

- No protection against a compromised endpoint/device.
- No global availability guarantee; delivery depends on relay reachability.
- No perfect metadata privacy (Nostr relays still see network-level and outer-event metadata).

### Metadata Privacy Protocol v2

Private event authors must not be linkable to an account or device identity.
Message events (kind 1060) carry no recipient tag: the recipient already knows
the sender's ratchet keys and subscribes by author, so naming its device would
only let relays link deliveries to it. Only an invite response names a target,
and that target is the public invite key. Envelopes from older clients that
still carry a recipient tag are read, never written or republished.

#### Why message events carry no recipient tag

Read this before adding any routing tag to a private event.

- **What the tag gave away.** Device keys are public (AppKeys), and anyone can
  query a relay. A recipient tag on every kind 1060 let anyone list which
  devices receive messages and when. A group message went out as a burst of
  events with one timestamp, each naming one member's device: the bursts give
  the membership, and the device missing from a burst is the sender.
- **History.** Removed in 0.0.104 (2026-04). Reintroduced in 2026-07 to route
  first-contact messages by recipient device, and in 2026-10 publish guards
  were built on "exactly one recipient tag". Removed again in Rust 0.0.177 /
  TypeScript 0.0.184 (2026-11-11). It came back once as a routing convenience;
  that is the mistake to avoid.
- **How delivery works without it.** A receiver subscribes to kind 1060 by
  `authors`: the sender's current and next ratchet key for every session, plus
  keys that still have missed messages. The first author of a session is learned
  from the invite response (kind 1059), which is found by `#p` on the public
  invite key, and the receiver then fetches that author's stored events. No
  event a receiver could decrypt was reachable only through the recipient tag.
- **The cost, and its limits.** Authors = people × devices per person × keys per
  device (2 for a healthy session; up to 10 inactive sessions are kept). Relay
  limits measured on 2026-11-11: strfry refuses a filter whose items exceed
  65,535 bytes (2,047 authors); its default frame of 131,072 bytes holds about
  1,950 hex authors per REQ; some relays allow 20 subscriptions per connection.
  A filter over a limit is refused whole, which stops all delivery from that
  relay rather than part of it. With two keys per device that cliff is about
  490 people with two devices each if everything is sent in one filter.
- **How the limits are handled.** `build_message_author_subscription_filters`
  (Rust) and `buildMessageAuthorSubscriptionFilters` (TypeScript) split authors
  into chunks of 1,000, one subscription each, and keep at most 12,000. An
  author normally falls in the chunk its key selects, so one ratchet step
  replaces one subscription. A peer can grind keys that share a prefix, so the
  key-selected layout is tried a bounded number of times and then replaced by
  fixed-size chunks in key order; the helpers always return and never emit an
  oversized filter. Past the limit, authors are dropped from the end of the
  priority order in `prioritized_message_authors` /
  `prioritizedSessionMessageAuthorPubkeys`: keys that only have missed messages
  from older ratchet periods go first, live keys of active sessions last. Both
  implementations must produce the same layout; a shared digest test checks it.
- **If this proves unworkable.** Receivers still read tagged envelopes, so a
  rollback is a sender-side release. Prefer fewer authors (expire idle sessions
  and old missed-message keys) over any tag that names an identity.
- **Still visible to relays.** The invite response names the public invite key,
  and applications' call-wake events (kind 21111) name the callee device.
In particular, the public invite key must never sign the inviter's first reply.
Both implementations derive a different initial responder key for each acceptance:
`t = SHA256("NIP-118/responder-key-blinding/v2" || NIP44-conversation-key ||
inviter-x-only-public-key || initiator-x-only-public-key)`. The inviter adds `t`
to the even-Y normalized invite secret modulo the curve order; the initiator
adds `t*G` to the even-Y invite point. Invalid scalars or infinity are errors.
The resulting key initializes the ordinary double ratchet. The invite response
still targets the invite key and hides the initiating identity inside encryption.

New private events, invite responses and public invites carry exactly one
`["v","2"]` tag; invite URLs carry `version: 2`. This marker identifies a format,
not proof of privacy or authenticity. Verify signatures and retain local signer
checks. `hasMetadataPrivacyVersion` / `has_metadata_privacy_version` support host
outbox migration. Unversioned sessions and cached peer invites must be replaced
through new handshakes; unversioned queued ciphertext must never be republished.
The supplied persistent outboxes retain blocked items locally. Applications must
retain message history and regenerate pending sends from their local plaintext
or report them as failed. Owned invites need a newer publication timestamp.

Regression tests inspect both directions of the public-invite transcript,
restored sessions, retries, arbitrary outer tags and persisted queues, with
matching even-Y and odd-Y key derivation vectors in Rust and TypeScript.

## Multi-Device Integration Contract

New clients and tools should use the shared multi-device helpers in this repo instead of
re-implementing policy ad hoc.

- AppKeys are an ordered authorization timeline, not just a set.
- Order AppKeys snapshots by Nostr `created_at`.
- Ignore stale AppKeys snapshots.
- If two AppKeys snapshots land in the same second, merge monotonically instead of letting
  arrival order shrink the authorized device set.
- Publishing a reduced AppKeys set is only valid for explicit device revocation or first-device
  bootstrap, not normal startup/reopen.
- Imported owner-key or `nsec` login on a fresh device must either register the current device or
  remain explicitly single-device.
- `NdrRuntime.registerCurrentDevice`, `registerDeviceIdentity`, and
  `ensureCurrentDeviceRegistered` confirm enrollment against signed relay snapshots,
  including first-device bootstrap. A stale or conflicting result rejects with a
  retryable setup error. Keep the selected transport and offer explicit retry.
  Registration is not atomic across devices: simultaneous sign-ins may need sequential
  retries. Another client's later write can still supersede a completed check.
- Same-second conflicting membership cannot confirm registration. An interrupted or
  failed local enrollment stays blocked across replay and restart until successful
  confirmation. Retry adds only the requested device to fresh verified membership;
  when equally new signed rosters conflict, retain only membership common to them.
  Never restore every member of a stale prepared roster.
- The lower-level `publishPreparedRegistration` rebases and publishes approval; its
  caller remains responsible for confirmation when using this split preparation API.
- After device registration or revocation, clients should refresh bootstrap state,
  subscriptions, and session routing.
- When a new direct-message session author appears in a `session-current-*` or
  `session-next-*` subscription, clients should do an immediate short replay/backfill for that
  author instead of waiting for the next periodic sweep.
- Self-DM routing must consider owner pubkey, sender/session pubkey, rumor author pubkey, `p`
  tags, and known own-device AppKeys/session state together. Inner rumor `pubkey` alone is not
  enough.
- Invite acceptance must preserve inviter owner/device attribution. Until AppKeys verifies a
  claimed owner, clients may need to fall back to device-identity routing rather than inventing
  ownership.
- Prefer the shared helpers over local policy forks:
- TypeScript: `applyAppKeysSnapshot`, `evaluateDeviceRegistrationState`,
  `shouldRequireRelayRegistrationConfirmation`, `resolveConversationCandidatePubkeys`,
  `resolveInviteOwnerRouting`, `DirectMessageSubscriptionTracker`,
  `buildDirectMessageBackfillFilter`,
  `resolveSessionPubkeyToOwner`, `hasExistingSessionWithRecipient`
- Rust: `apply_app_keys_snapshot`, `select_latest_app_keys_from_events`,
  `evaluate_device_registration_state`, `should_require_relay_registration_confirmation`,
  `resolve_invite_owner_routing`, `resolve_conversation_candidate_pubkeys`,
  `DirectMessageSubscriptionTracker`, `build_direct_message_backfill_filter`,
  `resolve_rumor_peer_pubkey`

Runtime integrations own relay history fetch. Consumers should treat new direct-message
subscription authors as a transport catch-up signal and run a short replay/backfill with the shared
helpers above.

## Group Messaging Model

Each sending device has a private signing key and sender-key chain for each group. It signs and publishes one kind 1060 event per ordinary message. Its only tags are the protocol version and an opaque header. Every receiving device can retrieve the same signed ciphertext by its sender-event author. A device learns that author and its chain key through an authenticated pairwise session.

Rosters, sender-key distributions, and repairs travel privately. A sender rotates its chain when an observed membership or device removal changes who may read future messages. A removed member may still recognize a sender's signing key or retain older messages. A device that has not learned the removal can still send with its previous view.

Use an anonymous relay connection for group-author subscriptions and backfill. Keep these reads separate from account/device authentication, identity discovery, and publishing. The relay sees which connections request the same authors and can correlate traffic by IP and timing. Group identifiers, identities and recipient tags stay off message events and group filters. In TypeScript pass the anonymous transport as `nostrGroupSubscribe` and optional `nostrGroupFetch`. Persist incoming messages before resolving the application's group callback and use a durable local publication handoff for retries.

Both ends must update to receive the new group traffic. Older clients only listen for per-recipient wrappers. Upgraded clients can still receive historical wrapped messages. Closed clients catch up from retained events when they reopen; push notification support depends on the host application.

## Scalability And Tradeoffs

An established sender publishes one payload per message. A device missing a chain requests it privately from the known, authorized writing device. It queries the group when the writer is unknown or it needs a membership revision. Key distribution, roster changes, and repair can add per-device traffic. Relay upload scales with the number of relays used. Delivery also depends on the relay retaining both the message and the controls needed to decrypt it.

## Implementations

| Language   | Directory       | Package                                                    |
| ---------- | --------------- | ---------------------------------------------------------- |
| TypeScript | [ts/](./ts)     | [npm](https://www.npmjs.com/package/nostr-double-ratchet)  |
| Rust       | [rust/](./rust) | [crates.io](https://crates.io/crates/nostr-double-ratchet) |

## Mobile FFI (optional)

For single-device pairwise iOS/Android integration, use
[`ndr-pairwise-ffi`](./rust/crates/ndr-pairwise-ffi). It exposes invite exchange, durable
pairwise sessions, disappearing messages, and explicit pending-action acknowledgement without
compiling AppKeys, linked-device, or group code. Publish and out-of-band actions expose their
session id so an app can admit the out-of-band response before publishing that session's
bootstrap event. Per-peer retirement durably removes one identity's sessions and queued actions
without resetting unrelated chats.

Use [`iris-chat-rs`](https://git.iris.to/#/npub1xdhnr9mrv47kkrn95k6cwecearydeh8e895990n3acntwvmgk2dsdeeycm/iris-chat-rs)
when the app needs AppKeys, multiple devices, sibling sync, or groups.

## Repository Layout

- `ts/`: TypeScript library
- `rust/crates/nostr-double-ratchet/`: Rust library with sessions, groups, AppKeys fact events, and event wire helpers
- `rust/crates/nostr-double-ratchet-sync/` and `ts/src/device-sync/`: compare and copy private history between a person's own devices
- `rust/crates/nostr-double-ratchet-pairwise-codec/`: strict pairwise inner-rumor codec
- `rust/crates/nostr-double-ratchet-pairwise/`: durable single-device pairwise runtime
- `rust/crates/ndr-pairwise-ffi/`: UniFFI bindings for the pairwise runtime

## Development And Tests

```bash
# Source size (all tracked Rust <= 1000 lines; TypeScript <= 500)
./scripts/check-source-size.sh

# TypeScript tests
pnpm -C ts test:once

# Local relay churn/latency benchmark
pnpm -C ts bench:relay-churn

# Rust library tests
cargo test -p nostr-double-ratchet --manifest-path rust/Cargo.toml
```

For exact integration behavior, treat the README as onboarding and the session-manager, invite,
and group tests as the behavioral source of truth.

## Multi-Device Test Policy

- Keep one explicit same-second AppKeys regression in library tests.
- Normal end-to-end and interop tests should avoid same-second AppKeys publishes unless the test
  is explicitly about that edge case.
- Keep heterogeneous-client coverage in the matrix. `iris-chat`, `iris-client`, and
  `iris-chat-rs` should not each trust only their own same-client tests.
- When possible, assert both self-sync and peer fanout across owner and linked devices.

## Formal Models

The [`formal/`](./formal) directory contains small TLA+ models for the rules that are easiest to
get subtly wrong in multi-device and invite handling.

- [`formal/session_manager_fanout`](./formal/session_manager_fanout):
  AppKeys replay ordering, monotonic same-second merges, revocation, and eventual fanout recovery.
- [`formal/invite_handshake`](./formal/invite_handshake):
  invite replay handling, unauthorized owner-claim rejection, and single-device fallback.
- [`formal/device_registration_policy`](./formal/device_registration_policy):
  the split policy for imported-device registration:
  first-device bootstrap may trust locally published AppKeys, but an additional device on an
  existing owner timeline must wait for relay-visible AppKeys before public-invite fanout trusts
  it.

The main TLA+ learning from the latest multi-device work is that there is no single global
registration rule that fits both bootstrap and additional-device flows. Always trusting local
AppKeys is too weak for additional devices; always requiring relay visibility is too strict for
bootstrap and recovery.

For language-specific usage, see:

- [ts/README.md](./ts/README.md)
- [rust/README.md](./rust/README.md)
