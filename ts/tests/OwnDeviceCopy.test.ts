import { expect, it } from "vitest";
import { finalizeEvent, generateSecretKey, getEventHash, getPublicKey, type VerifiedEvent } from "nostr-tools";
import { AppKeys } from "../src/AppKeys.js";
import { Session } from "../src/Session.js";
import { SessionManager } from "../src/SessionManager.js";
import { InMemoryStorageAdapter } from "../src/StorageAdapter.js";
import { generateEphemeralKeypair, generateSharedSecret } from "../src/inviteUtils.js";
import type { OnEventMeta } from "../src/session-manager/types.js";
import type { Rumor } from "../src/types.js";

const key = () => getPublicKey(generateSecretKey());

class Receiver extends SessionManager {
  async pair(ownerKey: Uint8Array, device: string, session: Session) {
    const owner = getPublicKey(ownerKey);
    const keys = new AppKeys([{ identityPubkey: device, createdAt: 1234 }]);
    const proof = finalizeEvent(keys.getEvent(ownerKey), ownerKey);
    this.updateDelegateMapping(owner, keys);
    const record = this.getOrCreateUserRecord(owner);
    record.appKeysEvent = proof;
    record.latestAppKeysCreatedAt = proof.created_at;
    record.ensureDevice(device).installSession(session, false, { persist: false });
    await this.storeUserRecord(owner);
  }
}

/** Exactly what `iris-chat-protocol` puts around a rumor for a person's other devices. */
const copy = (rumor: Rumor, conversationOwner: string, extra: object = {}) => JSON.stringify({
  protocol: "ndr-local-sibling-copy", version: 1, conversation_owner: conversationOwner, ...extra,
  payload: Buffer.from(JSON.stringify(rumor)).toString("base64"),
});

/** Encrypts any text the way the Rust engine does, not only a rumor. */
const seal = (session: Session, text: string): VerifiedEvent => {
  const inner = session as unknown as { ratchetEncrypt?: (text: string) => unknown };
  const encrypt = inner.ratchetEncrypt!;
  inner.ratchetEncrypt = () => encrypt.call(session, text);
  try { return session.sendEvent({ kind: 14, content: "", tags: [] }).event; }
  finally { delete inner.ratchetEncrypt; }
};

async function setup(sender: "own device" | "someone else") {
  const ownerKey = generateSecretKey(), owner = getPublicKey(ownerKey);
  const browserKey = generateSecretKey(), browser = getPublicKey(browserKey), phone = key();
  const manager = new Receiver(browser, browserKey, browser, () => () => {}, async (event) => event as VerifiedEvent,
    owner, { ephemeralKeypair: generateEphemeralKeypair(), sharedSecret: generateSharedSecret() }, new InMemoryStorageAdapter());
  await manager.init();
  const a = generateSecretKey(), b = generateSecretKey(), shared = generateSecretKey();
  await manager.pair(sender === "own device" ? ownerKey : generateSecretKey(), phone, Session.init(getPublicKey(a), b, false, shared));
  const seen: { rumor: Rumor; from: string; meta?: OnEventMeta }[] = [];
  manager.onEvent((rumor, from, meta) => { seen.push({ rumor, from, meta }); });
  return { manager, owner, phone, seen, session: Session.init(getPublicKey(b), a, true, shared) };
}

const written = (author: string, peer: string, content: string): Rumor => {
  const draft = { kind: 14, pubkey: author, created_at: 1234, tags: [["p", peer]], content };
  return { ...draft, id: getEventHash(draft) };
};

it("shows a message the person wrote on their phone, and later ones too", async () => {
  const { manager, owner, phone, seen, session } = await setup("own device");
  const peer = key();
  try {
    for (const text of ["Päivää 👋", "Second"]) {
      const rumor = written(phone, peer, text);
      expect(manager.processReceivedEvent(seal(session, copy(rumor, peer)))).toBe(true);
      expect(seen.at(-1)).toMatchObject({ rumor, from: owner,
        meta: { senderOwnerPubkey: owner, senderDevicePubkey: phone, conversationOwnerPubkey: peer, isCrossDeviceSelf: true } });
    }
  } finally { manager.close(); }
});

it("accepts such a copy only from the person's own device and only whole", async () => {
  const stranger = await setup("someone else"), own = await setup("own device");
  const peer = key();
  try {
    const rumor = written(stranger.phone, peer, "I am you");
    stranger.manager.processReceivedEvent(seal(stranger.session, copy(rumor, peer)));
    expect(stranger.seen).toEqual([]);
    const mine = written(own.phone, peer, "hello");
    for (const text of [
      copy({ ...mine, content: "changed" }, peer), copy(mine, "nobody"),
      copy(mine, peer, { version: 2 }), copy(mine, peer, { original_sender_device: key() }),
      JSON.stringify({ protocol: "ndr-local-sibling-copy", version: 1, conversation_owner: peer, payload: "%%%" }),
    ]) own.manager.processReceivedEvent(seal(own.session, text));
    expect(own.seen).toEqual([]);
    own.manager.processReceivedEvent(seal(own.session, copy(mine, peer)));
    expect(own.seen.map(({ rumor }) => rumor.content)).toEqual(["hello"]);
  } finally { stranger.manager.close(); own.manager.close(); }
});
