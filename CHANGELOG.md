# Changelog

## Unreleased

## Rust `nostr-double-ratchet-sync` 0.1.0 / TypeScript 0.0.192 - 2026-12-25

- Add device sync: a person's own devices compare their private histories with Negentropy and copy over what the other is missing. It is a separate Rust crate and the separate TypeScript entry point `nostr-double-ratchet/device-sync`, with the same packets, tested against each other. Records are defined by the app; transport, storage and time are plugged in, and packets may be lost, repeated or reordered.
- A newly listed device receives earlier history only after a yes on the device that has it, and cannot insert records from before it was first seen.
- Fix messages written on a phone never appearing in the same person's browser: the TypeScript engine now reads the envelope that the native engine puts around copies for a person's other devices. Such an envelope counts only when it comes from one of the person's own devices; `meta.conversationOwnerPubkey` names the conversation.
- Add `sendToOwnDevice` to `SessionManager` and `NdrRuntime`: delivers a rumor to one of the person's other devices and to no other, and keeps nothing for a device that cannot be reached.

## TypeScript 0.0.191 - 2026-12-11

- Remove the `Session` in-memory `conversationKeyCache` introduced in `0.0.190` so rotated ratchet private keys and derived conversation keys are derived on demand and not retained outside `skippedKeys`.

## Rust 0.0.182 / TypeScript 0.0.190 - 2026-12-11

- Optimize Rust and TypeScript ratchet and sender-key hot paths without changing wire formats or metadata privacy: single-HMAC dual KDF expansion, zero-allocation NIP-44 MAC prefilters (`Nip44Trial` / `HmacSha256Scratch`), turn-aware key order, deferred state cloning, direct `SenderKeyState.clone()`, and bounded conversation-key caching in TypeScript.
- Reduce redundant multi-device Rust delivery traffic by stopping inactive-session sibling duplication once the active session is proven bidirectional, recording local roster sync after self-authored metadata edits, and targeting only newly added local or remote devices when distributing an unchanged sender key.

## TypeScript 0.0.188 - 2026-11-26

- Target group sender-key repair responses to the authenticated requesting device when authorized by its owner's roster instead of broadcasting to every device of that owner.
- Deduplicate repair snapshots per key ID (lowest iteration, oldest-first), send only the latest eligible key on the first blind repair response before falling back to full history on retries, cap responder retry backoff at 5 minutes with automatic reset on sender-key rotation, and scope request/reply throttling per device and sender stream.
- Probe all known sender-key frontiers before blind scanning, scan the preferred/latest sender key first for out-of-order messages, skip redundant pending-event rescans on unchanged distribution replays, and preserve `bridgeSessionEvents: false` across `SessionGroupRuntime` initialization so `NdrRuntime` no longer processes incoming session events twice.

## Rust 0.0.181 - 2026-11-18

- Replaying a known group sender key after rotation keeps the receiver's preferred key. Linked devices avoid redundant key forwards and still receive earlier chain positions that unlock missed messages. This update uses the existing wire and storage formats.

## Rust 0.0.180 / TypeScript 0.0.187 - 2026-11-13

- Direct a missing group sender-key request to its authenticated writing device when that device is still authorized by its owner's current roster. Unknown senders and requests for a missing group revision retain their existing recovery paths.

## Rust 0.0.179 / TypeScript 0.0.186 - 2026-11-13

- Publish one anonymous sender-key event per ordinary group message and receive it by the authenticated sender's group author. Roster changes, key distribution, and repair remain pairwise. Group participants need updated clients.
- Reuse sibling key and metadata handoffs after restart. Refresh sender-key distribution for new devices and rotate on known device removal. TypeScript hosts supply an anonymous group subscribe/fetch transport and can persist the exact outgoing signed event before network delivery.

## Rust 0.0.178 / TypeScript 0.0.185 - 2026-11-11

- Subscribe to message authors in chunks. Both clients sent every sender
  ratchet key in one filter, which relays refuse past roughly 1,950 authors,
  stopping all delivery. New helpers split authors into chunks of 1,000 with a
  stable layout shared by Rust and TypeScript, cap the total at 12,000, and drop
  keys that only have missed messages from old ratchet periods first. The
  TypeScript runtime uses them and replaces only the chunk that changed. The
  README records why message events carry no recipient tag and what these
  limits are based on.
- Deliver group backlog across roster changes in Rust. A sender-key message
  sent under an older roster revision was dropped once the receiver held a
  newer one, so a device coming back online lost everything sent before the
  roster changes it had just applied. It is now delivered while both the sender
  and the local owner are members of the current roster. TypeScript never had
  this check.
- Accept an earlier copy of a sender-key distribution after a later one, in
  both implementations. Copies are made at different chain positions and can
  arrive in any order; the first to arrive used to decide which earlier
  messages were readable forever. Nothing becomes readable twice.
- Settle conflicting Rust roster snapshots of one revision deterministically
  (later edit, then content digest) instead of each device keeping its own, so
  two admins editing at once no longer split the group. The sender must still
  be an admin of the roster the receiver holds.
- No wire or handshake change. Messages from a member who was removed while the
  receiver was offline are still dropped, by design.

## Rust 0.0.177 / TypeScript 0.0.184 - 2026-11-11

- Stop naming the recipient device on message events. Kind 1060 envelopes from
  the Rust and TypeScript session managers now carry only the version and
  header tags, so a relay can no longer link deliveries, or a group fanout
  burst, to recipient devices. Recipients find messages through the sender
  ratchet keys they already subscribe to.
- Rust `message_event` refuses an envelope with a recipient; TypeScript
  `Session.sendEvent` refuses any outer tag. The TypeScript publisher and
  persistent outbox refuse recipient-tagged kind 1060 envelopes, including ones
  queued by an older version, and recognise shared group ciphertext by id
  (`markSharedGroupCiphertext`) because it now has the same shape as a pairwise
  carrier. Hosts with their own "exactly one `p`" check for kind 1060 must drop
  it before upgrading.
- Recipient-tagged envelopes from older clients still decrypt. No handshake,
  session or ciphertext format changes.
- Rust sessions keep header keys with skipped message keys, as TypeScript
  already did, so a late message from an old sender chain no longer fails with
  "invalid header" after the local ratchet key rotated out. Saved session state
  without the new field still loads.

## Rust 0.0.175 / TypeScript 0.0.183 - 2026-10-25

- Add a pure Rust group receive probe for the locally expected next message,
  with a caller-supplied trial budget and latest known key generation first.
  Preserve skipped keys, suspended history searches and apply-time authorization
  checks; a miss still requires ordinary history recovery.
- Try the expected next message before TypeScript group history searches, using
  a private local preference derived from authenticated key distributions.
  Keep delayed messages, older stores and failed preference writes recoverable.
- Keep public wire formats and identity boundaries unchanged. TypeScript history
  fallback remains synchronous; applications must not infer background scheduling
  guarantees from the new probe. Pairwise and codec versions are unchanged.
- Verify and retain the Rust package archive in CI alongside the tested npm
  artifact before publication.

## Rust 0.0.174 / Pairwise 0.0.172 - 2026-10-23

- Reuse fixed-salt HKDF setup within each bounded group-key search while
  preserving derived keys, authenticated results, trial budgets, and stored state.
- Update the pairwise runtime dependency. Public APIs, wire formats, TypeScript,
  and the pairwise codec are unchanged.

## Rust 0.0.173 / Pairwise 0.0.171 - 2026-10-23

- Derive direct-ratchet key pairs in fixed buffers while preserving the exact
  HKDF outputs, authentication, skipped-key recovery, and stored state.
- Add opaque, memory-only receive-input fingerprints so applications can avoid
  repeating failed authentication until the relevant session or authorization
  changes. Fingerprints borrow live state without copying secret snapshots.
- Update the pairwise runtime dependency. Wire formats, TypeScript, and the
  pairwise codec are unchanged.

## Rust 0.0.172 / Pairwise 0.0.170 - 2026-10-23

- Reduce group key-search bookkeeping with a bounded ordered queue and fixed-size
  key derivation buffers. Preserve the full recovery window, trial budgets,
  retained-key ordering, and authenticated receive results.
- Preserve oversized and unusual imported skipped-key states without changing
  the persisted format or when those keys are pruned.
- Update the pairwise runtime to consume the Rust library change. Public APIs,
  wire formats, TypeScript, and the pairwise codec are unchanged.

## TypeScript 0.0.179 - 2026-10-20

- Rebase prepared device registration onto fresh verified membership, adding only
  the requested device so stale preparation cannot restore removed siblings.
- Confirm high-level enrollment against signed relay snapshots, including the
  first device. Conflicting or stale evidence returns a retryable setup error;
  interrupted or failed authorization remains blocked across replay and restart.
- Preserve newer roster updates during asynchronous signing and storage writes.
  Concurrent enrollment remains a bounded conflict check, not an atomic operation;
  applications should offer explicit retry without changing encryption protocols.
- Existing wire formats and Rust APIs are unchanged.

## TypeScript 0.0.178 - 2026-10-19

- Add optional `createPersistentNostrOutbox` hooks for durable runtime publication:
  preserve exact signed envelopes until relay acknowledgment, bound concurrent
  sends, retry after restart, and stop background work when closed or empty.
- Keep independent queued messages moving after individual delivery failures and
  support an idempotent application delivery-status callback before removal.
- Document explicit invite publication after device registration. Existing runtime
  defaults, wire messages, and Rust APIs are unchanged.

## Rust 0.0.170 - 2026-10-04

- Add resumable group decryption with a caller-supplied trial budget. Searches
  retain the full recovery window and apply ratchet changes only after validating
  current sender, membership, revision, and key state.
- Separate pure receive planning from application so callers can yield without
  cloning or writing a durable checkpoint on each unfinished search slice.
- Bound suspended key material to the existing retained-key tail. Existing APIs,
  stored state, and message formats remain compatible; TypeScript, pairwise
  runtime, and pairwise codec versions are unchanged.

## Rust 0.0.169 - 2026-10-04

- Add allocation-free message-sender and borrowed roster lookups, avoiding full
  ratchet snapshots during incoming message ownership checks. Routing order,
  authorization requirements, stored state, and message formats are unchanged.
- TypeScript, pairwise runtime, and pairwise codec versions are unchanged.

## TypeScript 0.0.175 - 2026-09-30

- Retain device names and client descriptions in owner and peer AppKeys snapshots.
- Return independent snapshot copies so callers cannot mutate stored membership
  or labels, avoiding repeated metadata refreshes during device synchronization.

## TypeScript 0.0.173 / Rust 0.0.168 - 2026-09-30

- Try every matching Rust receive session before rejecting a message, preserving
  delayed replies when repeated invitation handshakes share a message author.
- Skip local group-message echoes and redundant decryption attempts without
  changing the message format or advancing unsuccessful receive state.
- Persist TypeScript group-key distribution, queued-send ratchets, and pending
  deliveries before publishing; recover interrupted handoffs after restart.
- Preserve established TypeScript sessions across duplicate invitation responses
  and failed saves, and send each group-key handoff to linked devices only once.
- Keep TypeScript recipient subscriptions stable as contacts change, deduplicate
  relay copies, and skip encrypted envelopes addressed to another device.
- Avoid unrelated device-queue reads and prioritize known message authors during
  TypeScript catch-up, reducing work in large multi-device groups.

## TypeScript 0.0.172 - 2026-09-22

- Carry existing account-signed device approval in an optional encrypted invite
  response field, allowing recipients to verify a sender without receiving its
  separate registration first.
- Persist exact signed approval so linked devices can include it after restart
  without possessing the account secret key.
- Preserve known revocations and reject forged, mismatched, or conflicting proof.
- Preserve existing handshake and message formats; verify bidirectional delivery
  with TypeScript 0.0.171 and compatibility with the Rust 0.0.167 handshake parser.

## TypeScript 0.0.171 - 2026-09-21

- Rotate group sender keys before sending whenever the membership differs from
  the key's recorded recipients, including after restart or an interrupted write.
- Reject sends and key rotation by a removed local owner, and abort sends if
  membership changes while keys are being distributed.
- Preserve recipient-scoped historical key repair so remaining members and linked
  devices can recover missed messages; document its forward-secrecy tradeoff.
- Preserve the message wire format and Rust 0.0.167 compatibility.

## TypeScript 0.0.170 / Rust 0.0.167 - 2026-09-07

- Authenticate shared-channel event authors, kinds, IDs, and signatures before
  decrypting in both languages, rejecting repackaged captured ciphertext.
- Preserve TypeScript sender-key state when encryption or authentication fails;
  reject invalid counters and counter wraparound.
- Authenticate TypeScript group events before recording replay IDs or queueing
  them, preventing forged wrappers from suppressing authentic messages.
- Restrict incoming disappearing-message settings to the authenticated peer's
  conversation; only verified sibling devices may select another peer by tag.
- Require Rust `nostr` 0.44.7 to address dependency security advisories, including
  NIP-44 decryption resource exhaustion (RUSTSEC-2026-0227).
- Preserve the existing message wire format.

## TypeScript 0.0.169 - 2026-09-07

- Separate signed publication from relay acknowledgments across runtime, AppKeys,
  delegate, and group APIs, with optional signing and durable host-enqueue hooks.
- Keep local handoff failures observable and queued direct messages retryable, and
  report background transport errors without unhandled rejections.
- Await only each event notification's own handoff, preserving incoming message
  progress and causal work while local storage or relays are slow.
- Preserve the legacy unsigned callback's signing wait and bounded relay-visible
  device authorization checks; no wire-format or Rust changes.

## 0.0.167 - 2026-09-05

- Preserve skipped TypeScript message keys under the previous ratchet sender so delayed
  messages remain readable after a ratchet turn and a session restore.
- Cover delayed-message delivery, duplicate handling, and continued replies for both
  initiator roles, and remove a redundant invite-response round-trip test.
- Keep the existing wire format and Rust 0.0.166 compatibility unchanged.

## 0.0.166 - 2026-08-10

- Bind each invite responder identity to its advertised session key with a mandatory,
  transcript-bound Schnorr proof, preventing another identity from claiming an observed
  bootstrap key from the same invite.
- Reject signed or extended inner rumors, malformed successor keys, oversized encrypted
  payloads, and invalid NIP-44 versions before ratchet state is committed.
- Add a durable single-device pairwise runtime and UniFFI surface for forward-secure direct and
  disappearing messages without AppKeys, linked-device, or group dependencies.
- Persist encrypted ratchet state and pending transport actions atomically, with explicit
  acknowledgement and restart-safe replay/skipped-key handling.
- Seal local state with a length-capable XChaCha20-Poly1305 format and migrate legacy NIP-44
  state on open, removing NIP-44's 65,408-byte plaintext ceiling from durable storage.
- Add durable per-peer retirement so identity rebinds erase that peer's sessions and queued
  transport actions without resetting unrelated pairwise chats.
- Use portable exclusive file locking and atomic rename publication for pairwise state so the
  durable runtime opens on Android as well as desktop targets.
- Split oversized legacy Rust and TypeScript modules without changing their public APIs, and
  enforce repository-wide limits of 1,000 Rust lines and 500 TypeScript-family lines in CI.

## 0.0.165 - 2026-07-16

- Refresh supported TypeScript runtime and development dependencies, including
  `nostr-tools`, Vite, Vitest, ESLint, and WebSocket tooling; the frozen lock now
  has no known OSV advisories.
- Preserve the existing ratchet wire and public API while revalidating
  TypeScript-to-Rust and Rust-to-TypeScript message vectors.

## 0.0.164 - 2026-07-16

- Add trusted AppKeys snapshot import and export APIs for transferring verified device rosters between runtimes without introducing another wire format.
- Preserve roster timestamps and local device labels across transfer, persistence, restart, and direct-message subscription updates while rejecting stale snapshots.
- Emit Node-compatible `.js` specifiers in TypeScript declarations so cold ESM consumers can type-check the package with NodeNext resolution.

## 0.0.163 - 2026-07-02

- Encode invite-response inner payloads as unsigned kind `1060` rumors with valid event ids, matching the NIP-118-style wrapper while keeping the deeper session payload unchanged.
- Add Rust/TypeScript invite-response interop vectors for the hard-cut inner rumor format.

## 0.0.162 - 2026-07-01

- Encode compact linked-device requests as strict three-part codes carrying QR-safe metadata for requested device/client labels.
- Keep deterministic link invite derivation independent of label metadata across TypeScript and Rust.

## 0.0.161 - 2026-07-01

- Remove the Rust `nostr-double-ratchet-runtime` crate and old `ndr-ffi` UniFFI crate; reusable app runtime and mobile FFI now live in `iris-chat-rs`.
- Keep direct-message and invite-response subscription catch-up helpers in `nostr-double-ratchet` without depending on the removed runtime event layer.

## 0.0.147 - 2026-05-23

- Hide sender-key key ids and message counters from new one-to-many outer messages, including the standalone Rust and TypeScript helpers.
- Keep legacy no-header one-to-many messages readable while new events carry only ciphertext plus an encrypted cover header.
- Add blind sender-key decrypt support so hidden-counter group messages can still recover from out-of-order delivery.
- Allow sender-key repair requests for hidden-counter messages without re-publishing the hidden key id or message number.

## 0.0.146 - 2026-05-20

- Expose the default sender-key repair retry cadence as a deterministic helper so clients can share the same backoff without moving app scheduling state into the protocol core.
- Add a helper for deriving a sender-key repair request from a blocked sender-key message and its pending handle result.
- Bring the TypeScript group sender-key path to repair parity with Rust: 10447 repair request rumors, request/response APIs, durable sender-key repair snapshots, and removed-member authorization checks.
- Preserve TypeScript receiver sender-key state until decrypted group plaintext passes validation, so malformed or wrong-group ciphertext cannot burn the next valid message key.
- Add TypeScript/Rust sender-key repair request vectors to lock down the cross-language 10447 wire format.
- Add a larger TLA+ sender-key repair safety config that checks repair after the sender chain has advanced.

## 0.0.145 - 2026-05-20

- Add sender-key repair requests so receivers can ask a sender to resend the key material and, when needed, the current group metadata for a blocked group message.
- Record sender-key repair snapshots with recipient authorization windows, preventing removed members and pre-join late members from receiving keys they were not meant to have.
- Encode sender-key repair requests as authenticated kind 10447 rumors with group, sender, key, message, and optional revision tags.
- Expand the formal group sender-key and direct-message subscription models for repair and liveness cases.

## 0.0.144 - 2026-05-19

- Add optional `picture` and `about` fields to `GroupSnapshot` so the group avatar URL and free-text description travel in the same revisioned metadata snapshot as name/membership, rather than over a separate side channel that out-of-sync members can miss.
- Add `GroupManager::update_picture` / `GroupManager::update_about` admin APIs mirroring `update_name`.
- Wire-compatible: missing fields decode as `None`, and outbound snapshots omit them when unset, so older 0.0.x peers keep round-tripping snapshots unchanged.

## 0.0.143 - 2026-05-19

- Sync remote-created group metadata to local sibling devices for AppCore-owned protocol engines.
- Heal duplicate sender-key snapshot records left by older local-sibling sender-key forwarding behavior.

## 0.0.142 - 2026-05-08

- Verify unsigned inner event ids before pairwise codec decode, runtime queue storage, and old group unsigned-event wrapper decode.
- Reject outbound `NdrRuntime::send_event` rumors whose inner author does not match the runtime owner.

## 0.0.141 - 2026-05-07

- Include sender-key group messages in local-sibling prepared sends so linked devices receive AppCore group messages from sibling devices.

## 0.0.140 - 2026-05-07

- Expose session-manager support APIs for AppCore-owned protocol engines, including targeted remote and local-sibling sends.
- Preserve claimed owner metadata on processed invite responses so host apps can reconcile device sessions without `NdrRuntime` ownership.

## 0.0.139 - 2026-05-06

- Add canonical nearby envelope helpers for atomic `inv`/`want` messages without top-level peer routing fields.
- Include optional author metadata on nearby inventory announcements so mobile peers can decide whether to request a payload before fetching it.

## 0.0.138 - 2026-05-04

- Switch group metadata to a snapshot-only model and slim `group_manager` accordingly.
- Restore the legacy sender-key group wire format so older peers and snapshot consumers stay interoperable.
- Make sibling workspace dev-deps path-only and refresh the crates.io publish script.

## 0.0.137 - 2026-05-04

- Merge htree/master with the latest private invite, linked-device fanout, and runtime durability work into the published Rust crates.

## 0.0.136 - 2026-05-02

- Let apps create additional local private invites without publishing them as relay-discoverable invite events.
- Preserve private invite URL metadata and enforce one-use invite links after a successful response.
- Accept owner claims carried by private capability invites/responses so multi-device private links install sessions under owner keys immediately.

## 0.0.135 - 2026-05-02

- Align the TLA+ models with the current runtime subscription, group sender-key, and session send-selection behavior.
- Include skipped-key sender authors in message-push subscription filters and match TypeScript/Rust active session send preference.
- Add a local triad relay churn/latency benchmark for direct and group `NdrRuntime` traffic.

## 0.0.134 - 2026-05-02

- Move chat inner-event construction into neutral Rust/TypeScript message builder helpers.
- Keep `Session` focused on ratchet encryption/decryption of unsigned inner events; update tests, FFI, and docs to build text/reaction/typing/receipt rumors outside `Session`.
- Route `SessionManager` message creation through the shared builders while preserving direct-message, expiration, reaction, receipt, and typing behavior.

## 0.0.133 - 2026-05-02

- Include stored device-record identities in the Rust known-device roster helper, matching the TypeScript runtime surface when AppKeys are not cached.
- Add Rust coverage for loaded device records without AppKeys still contributing to protocol backfill/device roster inspection.

## 0.0.132 - 2026-05-02

- Expose known device identity rosters through `SessionManager` and `NdrRuntime` in Rust and TypeScript.
- Add Rust runtime coverage for a fresh same-owner device sending to an existing peer chat while the old same-owner device receives the sender copy as a self message.
- Assert the same roster helper in the TypeScript fresh same-nsec runtime regression.

## 0.0.131 - 2026-05-02

- Add runtime coverage for a fresh same-owner client with existing AppKeys sending into an existing peer chat and syncing the sender copy to the old device.
- Move TypeScript user-record storage, hydration, ordered writes, deletion, and legacy migrations out of `SessionManager`.

## 0.0.130 - 2026-05-02

- Remove the product-specific `IrisRuntime` alias from the neutral `nostr-double-ratchet` API and docs.
- Continue splitting TypeScript `SessionManager` internals into smaller policy and helper modules.

## 0.0.129 - 2026-05-02

- Split Rust `SessionManager` internals into focused policy, queue, invite bootstrap, and session-selection modules.
- Split TypeScript expiration policy and device session selection into reusable helpers with focused regression coverage.
- Rename nearby LAN service labels from `ndr` to `iris`.

## 0.0.128 - 2026-05-02

- Mark the `ndr` CLI crate as deprecated. Use the `iris` CLI from the
  `iris-chat` crate instead.
- Align TypeScript direct sends and queued flushes around the same best-session
  device path, so an inactive send-capable ratchet can recover when the active
  session is receive-only.

## 0.0.127 - 2026-04-30

- Apply a verified owner's full AppKeys roster immediately when accepting invite-link and public-invite devices, including sibling public invite discovery.
- Preserve the owner-device session when AppKeys lists delegate devices only, so replies keep using the established peer session.
- Carry inner-message and target-device publish metadata through Rust, FFI, and `ndr send` so CLI interop returns the encrypted event for the intended device.

## 0.0.126 - 2026-04-30

- Route `ndr-ffi` session operations through `NdrRuntime` wrapper APIs so FFI consumers do not depend on direct `SessionManager` access.

## 0.0.125 - 2026-04-30

- Add `NdrRuntime::protocol_backfill_filters(...)` so host apps fetch NDR protocol catch-up through the runtime boundary instead of rebuilding AppKeys, device-invite, invite-response, and message-author filters themselves.
- Include current-device invite-response backfill in the runtime-owned filter set so linked devices can recover sibling sessions after offline periods.

## 0.0.124 - 2026-04-29

- Fix linked-device direct-message fanout by preferring the active bidirectional ratchet session over stale inactive receive snapshots while still falling back to send-capable inactive sessions when needed.
- Backfill recent pairwise session events before one-shot `ndr send` delivery so the CLI can catch up with relay-visible device/session state.
- Align TypeScript header decryption with Rust for same-chain events authored by the peer's advertised next ratchet key.

## 0.0.123 - 2026-04-29

- Publish the Rust crates with linked-secondary group delivery fixed for `ndr listen`.
- Publish the runtime device invite after link acceptance so peer devices can establish sessions to linked devices without re-enabling public invite discovery.

## 0.0.122 - 2026-04-29

- Publish the Rust crates with `ndr` command handling routed through `NdrRuntime`.
- Add runtime support APIs for CLI session, invite, group, listen, and send workflows without direct `SessionManager` access.
- Harden public invite publication, preserve required AppKeys devices in snapshots, and reduce CLI relay send latency.

## 0.0.121 - 2026-04-28

- Decrypt encrypted AppKeys device labels when owner-key runtimes backfill or subscribe to their own AppKeys events, preserving human device labels after relay refreshes.

## 0.0.120 - 2026-04-28

- Pass group inner event ids through `NdrRuntime` publish callbacks so apps can correlate one-to-many group publishes with local group message records.

## 0.0.119 - 2026-04-28

- Pass the inner rumor event id through `NdrRuntime` publish callbacks so apps can correlate encrypted outer publishes with local message records.

## 0.0.118 - 2026-04-28

- Reject direct-message wrapper events whose outer author is not the expected ratchet author for the session, preventing same-invite linked-device bootstraps from corrupting sibling sessions.
- Keep accepting peer invites until an active device session can actually receive, improving same-owner fanout when multiple runtimes register concurrently.
- Add runtime coverage for same-owner fanout across three registered runtimes.

## 0.0.117 - 2026-04-28

- Feed the runtime's current local owner AppKeys snapshot into the session core before owner setup, so same-owner multi-device sends can fan out to newly registered sibling devices even if the session AppKeys subscription missed an update.

## 0.0.116 - 2026-04-28

- Feed AppKeys events observed by `NdrRuntime` into the session core as well as runtime device state, keeping owner-device session discovery aligned with runtime AppKeys subscriptions.
- Feed locally published AppKeys registrations/revocations back into the session core before updating runtime state, reducing same-owner multi-device fanout races.

## 0.0.115 - 2026-04-28

- Preserve freshly accepted own-device sessions across delayed AppKeys snapshots that do not yet list the linked device, preventing duplicate linked-device ratchets.
- Extend linked-device fanout coverage for stale AppKeys arriving between link acceptance and device registration.

## 0.0.114 - 2026-04-28

- Deduplicate concurrent link-invite accepts so the TypeScript runtime cannot create parallel ratchet sessions for the same linked device.
- Add linked-device fanout coverage for duplicate link-accept races.

## 0.0.113 - 2026-04-28

- Subscribe newly added runtime direct-message authors immediately while keeping stale-author removal throttled, reducing missed live delivery during rapid ratchet author changes.
- Install accepted invite sessions before emitting the invite response publish, preventing duplicate invite acceptance from racing the local session state and diverging linked-device ratchets.
- Reuse existing device-invite sessions when replayed device invite events arrive after a session has already been accepted.
- Preserve newly accepted own-device sessions when an older AppKeys event lacking that device arrives before the confirming multi-device AppKeys event.
- Add runtime coverage for immediate author additions during the direct-message subscription throttle window.

## 0.0.112 - 2026-04-28

- Preserve queued runtime sends when provisional single-device setup is replaced by real AppKeys, so messages sent before peer discovery completes flush to the newly authorized devices.
- Add runtime coverage for async peer discovery plus linked-device fanout.

## 0.0.111 - 2026-04-28

- Flush queued device targets after `SessionManager.sendEvent(...)` so messages queued during session setup are delivered as soon as the just-created session becomes usable.

## 0.0.110 - 2026-04-28

- Wait for relay-visible AppKeys when registering a linked device identity, matching current-device registration behavior and avoiding sends before linked-device fanout is established.

## 0.0.109 - 2026-04-28

- Emit decrypted TypeScript session messages through the same runtime event queue as publish/subscribe work, matching the Rust feed/drain model more closely.
- Keep `NdrRuntime.onSessionEvent` as the app-facing callback while routing it from drained runtime events instead of attaching directly to `SessionManager`.
- Add linked-device runtime coverage for owner messages delivered to a linked runtime after link invite registration.

## 0.0.108 - 2026-04-28

- Move TypeScript `NdrRuntime` to the Rust-style feed/emit split for session-manager relay work.
- Add runtime construction for `SessionManager` so AppKeys, invite, invite-response, and publish events are emitted by the session core and executed by `NdrRuntime`.

## 0.0.107 - 2026-04-28

- Expose session user records and message push author lookup through `NdrRuntime` so apps can treat the runtime as the production boundary.

## 0.0.106 - 2026-04-28

- Preserve relay AppKeys event timestamps when refreshing runtime device state, preventing linked devices from treating fresh registrations as stale.
- Forward the outer wrapper event through the SessionManager user-record bridge so `outerEventId` metadata is populated.

## 0.0.105 - 2026-04-28

- Add a notification-preview helper for decrypting candidate session events without mutating durable ratchet state.
- Include the outer wrapper event id in session event metadata so apps can cache notification previews by outer event id.

## 0.0.104 - 2026-04-28

- Publish a clean release after yanking/deprecating 0.0.103.
- Keep encrypted kind 1060 wrappers free of outer recipient routing tags.

## 0.0.102 - 2026-04-27

- Pin the Rust crates to `nostr` 0.44.2 and `nostr-sdk` 0.44.1.
- Speed up `e2e_group_listen` by bounding concurrent real relay/listener scenarios instead of blocking Tokio worker threads with a synchronous global test lock.

## 0.0.101 - 2026-04-27

- Update the Rust crates to `nostr` 0.44 and `nostr-sdk` 0.44.
- Adapt CLI relay fetch, subscribe, and publish paths to the current single-filter and borrowed-event APIs.
- Preserve shared-channel self `p` tags under the newer Nostr event builder behavior.
- Refresh Rust, FFI, CLI, and interop tests for the new SDK APIs.

## 0.0.100 - 2026-04-26

- Align the Rust workspace/crate versions with the TypeScript package release.
- Update TypeScript e2e harnesses to use the current `receiveEvent(...)` and
  `Invite.accept(...)` APIs.
- Mirror the runtime-owned direct-message subscription architecture in the TypeScript package.
- Add fed-event `Session.receiveEvent(...)` and `SessionManager.processReceivedEvent(...)` paths for external relay dispatch.
- Have `NdrRuntime` subscribe to current direct-message authors and resubscribe when ratchet/session state changes.
- Add TypeScript runtime coverage for direct messages delivered through `NdrRuntime`.

## 0.0.99 - 2026-04-26

- Move direct-message subscription ownership from `Session`/`SessionManager` into `NdrRuntime`.
- Keep `Session` focused on ratchet state and encryption/decryption; callers now feed received events through runtime/manager APIs.
- Speed up `ndr listen` startup by removing the redundant filesystem watcher path and flushing runtime subscriptions immediately.
- Fix shared-channel group invite acceptance so accepted sessions are imported into `SessionManager` before follow-up messages.
- Tighten group-listener e2e coverage so a single group send must reach every other participant.

## 0.0.98 - 2026-04-26

- Preserve original inner rumor IDs when queued session-manager publishes flush later.
- Surface queued publish metadata through Rust and FFI event streams so apps can attach relay ACKs to the original queued chat message.
- Add regression coverage for queued publish metadata preservation across setup and retry flows.
