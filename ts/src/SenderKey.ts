import { bytesToHex, hexToBytes } from "@noble/hashes/utils";
import * as nip44 from "nostr-tools/nip44";

import { base64Decode, base64Encode } from "./base64.js";
import { HmacSha256Scratch, senderKeyTrial } from "./group/SenderKeyTrial.js";

/**
 * Maximum number of message keys we will derive-and-cache to support out-of-order delivery.
 *
 * This mirrors the Rust implementation and is intentionally higher than the 1:1 ratchet MAX_SKIP.
 */
export const SENDER_KEY_MAX_SKIP = 10_000;

/** Bound the amount of cached skipped message keys to limit memory/CPU DoS. */
export const SENDER_KEY_MAX_STORED_SKIPPED_KEYS = 2_000;

const SENDER_KEY_EXTRACT = new HmacSha256Scratch();
SENDER_KEY_EXTRACT.setKey(new TextEncoder().encode("ndr-sender-key-v1"));
const EXPAND_SCRATCH = new HmacSha256Scratch();
const NEXT_CHAIN_INFO = new Uint8Array([1, 1]);
const MESSAGE_KEY_INFO = new Uint8Array([2, 1]);
const PRK_SCRATCH = new Uint8Array(32);

export interface SenderKeyDistribution {
  groupId: string;
  keyId: number;
  /** Hex-encoded 32-byte chain key */
  chainKey: string;
  iteration: number;
  /** UNIX seconds */
  createdAt: number;
  /** Per-sender outer pubkey used to publish group messages */
  senderEventPubkey?: string;
}

function isNonNegativeInt(v: unknown): v is number {
  return typeof v === "number" && Number.isInteger(v) && v >= 0;
}

export function parseSenderKeyDistribution(
  content: string,
): SenderKeyDistribution | null {
  try {
    const d = JSON.parse(content) as Partial<SenderKeyDistribution>;
    if (
      !d || typeof d !== "object" ||
      typeof d.groupId !== "string" ||
      !isNonNegativeInt(d.keyId) ||
      typeof d.chainKey !== "string" || !/^[0-9a-f]{64}$/i.test(d.chainKey) ||
      !isNonNegativeInt(d.iteration) ||
      !isNonNegativeInt(d.createdAt) ||
      (d.senderEventPubkey !== undefined && typeof d.senderEventPubkey !== "string")
    ) {
      return null;
    }
    return d as SenderKeyDistribution;
  } catch {
    return null;
  }
}

export interface SenderKeyStateSerialized {
  keyId: number;
  /** Hex-encoded 32-byte chain key */
  chainKey: string;
  iteration: number;
  /** messageNumber -> hex-encoded 32-byte key */
  skippedMessageKeys?: Record<string, string>;
}

export interface SenderKeyBlindDecryptResult {
  keyId: number;
  messageNumber: number;
  plaintext: string;
}

interface SenderKeyBlindDecryptPlan extends SenderKeyBlindDecryptResult {
  nextState: SenderKeyState;
}

function deriveMessageKeyInto(
  chainKey: Uint8Array,
  nextChainOut: Uint8Array,
  messageKeyOut: Uint8Array,
): void {
  // Exactly kdf(chainKey, salt, 2): each output is one HKDF block,
  // HMAC(PRK, info || 0x01). Share HMAC setup, not secret key material.
  SENDER_KEY_EXTRACT.digest1Into(chainKey, PRK_SCRATCH);
  EXPAND_SCRATCH.setKey(PRK_SCRATCH);
  PRK_SCRATCH.fill(0);
  EXPAND_SCRATCH.digest1Into(NEXT_CHAIN_INFO, nextChainOut);
  EXPAND_SCRATCH.digest1Into(MESSAGE_KEY_INFO, messageKeyOut);
  EXPAND_SCRATCH.destroy();
}

function deriveMessageKey(chainKey: Uint8Array): [Uint8Array, Uint8Array] {
  const nextChainKey = new Uint8Array(32);
  const messageKey = new Uint8Array(32);
  deriveMessageKeyInto(chainKey, nextChainKey, messageKey);
  return [nextChainKey, messageKey];
}

function bytesEqual32(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== 32 || b.length !== 32) return false;
  let diff = 0;
  for (let i = 0; i < 32; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function decryptWithMessageKeyBytes(
  messageKey: Uint8Array,
  ciphertextBytes: Uint8Array,
): string {
  const payload = base64Encode(ciphertextBytes);
  return nip44.v2.decrypt(payload, messageKey);
}

function assertU32(value: number, name: string): void {
  if (!Number.isInteger(value) || value < 0 || value > 0xffff_ffff) {
    throw new Error(`Invalid ${name} (expected u32)`);
  }
}

/**
 * Signal-style "sender key" state (symmetric chain) for efficient one-to-many group messages.
 *
 * A sender distributes a fresh SenderKeyDistribution to each group member over a 1:1 Double Ratchet
 * session (forward-secure), then publishes group messages once using OneToManyChannel.
 */
export class SenderKeyState {
  readonly keyId: number;
  private chainKey: Uint8Array;
  private iteration: number;
  private skippedMessageKeys: Map<number, Uint8Array>;

  constructor(keyId: number, chainKey: Uint8Array, iteration: number) {
    assertU32(keyId, "keyId");
    if (!(chainKey instanceof Uint8Array) || chainKey.length !== 32) {
      throw new Error("Invalid chainKey (expected 32 bytes)");
    }
    assertU32(iteration, "iteration");

    this.keyId = keyId >>> 0;
    this.chainKey = new Uint8Array(chainKey);
    this.iteration = iteration >>> 0;
    this.skippedMessageKeys = new Map();
  }

  chainKeyBytes(): Uint8Array {
    return new Uint8Array(this.chainKey);
  }

  iterationNumber(): number {
    return this.iteration;
  }

  skippedLen(): number {
    return this.skippedMessageKeys.size;
  }

  hasSkippedKey(messageNumber: number): boolean {
    return this.skippedMessageKeys.has(messageNumber >>> 0);
  }

  clone(): SenderKeyState {
    const copy = new SenderKeyState(this.keyId, this.chainKey, this.iteration);
    for (const [number, key] of this.skippedMessageKeys) {
      copy.skippedMessageKeys.set(number, new Uint8Array(key));
    }
    return copy;
  }

  encryptToBytes(plaintext: string): {
    messageNumber: number;
    ciphertext: Uint8Array;
  } {
    const { messageNumber, ciphertext } = this.encrypt(plaintext);
    return { messageNumber, ciphertext: base64Decode(ciphertext) };
  }

  encrypt(plaintext: string): { messageNumber: number; ciphertext: string } {
    if (this.iteration === 0xffff_ffff) {
      throw new Error("sender-key iteration overflow");
    }
    const messageNumber = this.iteration;
    const [nextChainKey, messageKey] = deriveMessageKey(this.chainKey);
    const ciphertext = nip44.v2.encrypt(plaintext, messageKey);

    this.chainKey = nextChainKey;
    this.iteration += 1;
    return { messageNumber, ciphertext };
  }

  decryptFromBytes(messageNumber: number, ciphertextBytes: Uint8Array): string {
    assertU32(messageNumber, "messageNumber");
    const msgNum = messageNumber;

    // Old message: try cached skipped key.
    if (msgNum < this.iteration) {
      const messageKey = this.skippedMessageKeys.get(msgNum);
      if (!messageKey) {
        throw new Error("Missing skipped sender key message");
      }
      const plaintext = decryptWithMessageKeyBytes(messageKey, ciphertextBytes);
      this.skippedMessageKeys.delete(msgNum);
      return plaintext;
    }

    // Fast-fail if the sender is too far ahead.
    const delta = msgNum - this.iteration;
    if (delta > SENDER_KEY_MAX_SKIP) {
      throw new Error("TooManySkippedMessages");
    }
    if (msgNum === 0xffff_ffff) {
      throw new Error("sender-key iteration overflow");
    }

    // Keep derived state local until the message authenticates. A forged ciphertext must not
    // advance the chain, consume skipped keys, or prune keys needed by genuine messages.
    let chainKey = this.chainKey;
    let iteration = this.iteration;
    const skippedMessageKeys = new Map(this.skippedMessageKeys);
    while (iteration < msgNum) {
      const [nextChainKey, messageKey] = deriveMessageKey(chainKey);
      chainKey = nextChainKey;
      skippedMessageKeys.set(iteration, messageKey);
      iteration += 1;
    }

    const [nextChainKey, messageKey] = deriveMessageKey(chainKey);
    const plaintext = decryptWithMessageKeyBytes(messageKey, ciphertextBytes);
    this.chainKey = nextChainKey;
    this.iteration = iteration + 1;
    this.skippedMessageKeys = skippedMessageKeys;

    this.pruneSkipped();
    return plaintext;
  }

  /**
   * Probe only the locally expected next message, without scanning retained keys.
   * A miss leaves this state untouched and still requires ordinary history recovery.
   */
  planDecryptFrontier(
    ciphertextBytes: Uint8Array,
    preparedTrial?: (key: Uint8Array) => string | null,
  ): SenderKeyBlindDecryptPlan | null {
    if (this.iteration === 0xffff_ffff) return null;

    const [nextChainKey, messageKey] = deriveMessageKey(this.chainKey);
    let plaintext: string | null;
    try {
      const trial = preparedTrial ?? senderKeyTrial(ciphertextBytes);
      plaintext = trial(messageKey);
    } catch {
      return null;
    }
    if (plaintext === null) return null;

    // Copy retained keys only after authentication. Nothing in this plan consumes
    // skipped keys, and the caller must validate the plaintext before committing it.
    const nextState = this.clone();
    nextState.chainKey = nextChainKey;
    nextState.iteration = this.iteration + 1;
    return { nextState, keyId: this.keyId, messageNumber: this.iteration, plaintext };
  }

  planDecryptBlind(
    ciphertextBytes: Uint8Array,
    preparedTrial?: (key: Uint8Array) => string | null,
  ): SenderKeyBlindDecryptPlan {
    const trial = preparedTrial ?? senderKeyTrial(ciphertextBytes);
    for (const [messageNumber, messageKey] of this.skippedMessageKeys.entries()) {
      try {
        const plaintext = trial(messageKey);
        if (plaintext === null) continue;
        const nextState = this.clone();
        nextState.skippedMessageKeys.delete(messageNumber);
        return { nextState, keyId: this.keyId, messageNumber, plaintext };
      } catch {
        // Try the next cached key.
      }
    }

    const startIteration = this.iteration;
    const maxMessageNumber = Math.min(0xffff_ffff, startIteration + SENDER_KEY_MAX_SKIP);
    const chainKey = new Uint8Array(this.chainKey);
    const nextChainKey = new Uint8Array(32);
    const messageKey = new Uint8Array(32);
    const cap = SENDER_KEY_MAX_STORED_SKIPPED_KEYS;
    let ringNums: Uint32Array | undefined;
    let ringKeys: Uint8Array | undefined;
    let count = 0;

    try {
      for (let messageNumber = startIteration; messageNumber <= maxMessageNumber; messageNumber++) {
        deriveMessageKeyInto(chainKey, nextChainKey, messageKey);
        chainKey.set(nextChainKey);
        if (messageNumber === 0xffff_ffff) {
          throw new Error("sender-key iteration overflow");
        }

        try {
          const plaintext = trial(messageKey);
          if (plaintext !== null) {
            const nextState = this.clone();
            nextState.chainKey = new Uint8Array(chainKey);
            nextState.iteration = (messageNumber + 1) >>> 0;
            if (ringNums && ringKeys && count > 0) {
              const kept = Math.min(count, cap);
              for (let i = count - kept; i < count; i++) {
                const slot = i % cap;
                nextState.skippedMessageKeys.set(
                  ringNums[slot],
                  ringKeys.slice(slot * 32, slot * 32 + 32),
                );
              }
            }
            nextState.pruneSkipped();
            return { nextState, keyId: this.keyId, messageNumber, plaintext };
          }
        } catch {
          // A matching MAC still needs the canonical padding/version checks.
        }
        if (!ringNums) {
          ringNums = new Uint32Array(cap);
          ringKeys = new Uint8Array(cap * 32);
        }
        const slot = count % cap;
        ringNums[slot] = messageNumber;
        ringKeys!.set(messageKey, slot * 32);
        count++;
      }
    } finally {
      chainKey.fill(0);
      nextChainKey.fill(0);
      messageKey.fill(0);
      ringKeys?.fill(0);
    }

    throw new Error("sender-key blind decrypt failed");
  }

  decryptBlindFromBytes(
    ciphertextBytes: Uint8Array,
  ): SenderKeyBlindDecryptResult {
    const plan = this.planDecryptBlind(ciphertextBytes);
    this.replaceWith(plan.nextState);
    return {
      keyId: plan.keyId,
      messageNumber: plan.messageNumber,
      plaintext: plan.plaintext,
    };
  }

  decrypt(messageNumber: number, ciphertext: string): string {
    assertU32(messageNumber, "messageNumber");
    const msgNum = messageNumber;

    // Preserve Rust behavior: reject far-ahead message numbers without requiring a well-formed
    // ciphertext. This avoids turning a skip-limit error into a base64 error.
    if (msgNum >= this.iteration) {
      const delta = (msgNum - this.iteration) >>> 0;
      if (delta > SENDER_KEY_MAX_SKIP) {
        throw new Error("TooManySkippedMessages");
      }
    }

    const ciphertextBytes = base64Decode(ciphertext);
    return this.decryptFromBytes(msgNum, ciphertextBytes);
  }

  toJSON(): SenderKeyStateSerialized {
    const skipped: Record<string, string> = {};
    for (const [k, v] of this.skippedMessageKeys.entries()) {
      skipped[String(k)] = bytesToHex(v);
    }

    return {
      keyId: this.keyId,
      chainKey: bytesToHex(this.chainKey),
      iteration: this.iteration,
      skippedMessageKeys: Object.keys(skipped).length ? skipped : undefined,
    };
  }

  static fromJSON(data: SenderKeyStateSerialized): SenderKeyState {
    const state = new SenderKeyState(
      data.keyId,
      hexToBytes(data.chainKey),
      data.iteration,
    );
    if (data.skippedMessageKeys) {
      for (const [k, v] of Object.entries(data.skippedMessageKeys)) {
        const n = Number.parseInt(k, 10);
        if (!Number.isFinite(n)) continue;
        const keyBytes = hexToBytes(v);
        if (keyBytes.length !== 32) continue;
        state.skippedMessageKeys.set(n >>> 0, keyBytes);
      }
    }
    return state;
  }

  static fromDistribution(dist: SenderKeyDistribution): SenderKeyState {
    return new SenderKeyState(
      dist.keyId,
      hexToBytes(dist.chainKey),
      dist.iteration,
    );
  }

  private replaceWith(other: SenderKeyState): void {
    const copy = other.clone();
    this.chainKey = copy.chainKey;
    this.iteration = copy.iteration;
    this.skippedMessageKeys = copy.skippedMessageKeys;
  }

  /**
   * Make the messages before this state's first known chain position readable,
   * given an earlier point of the same chain.
   *
   * `origin` is the earliest chain point this state was built from, so no
   * message below it can have been read yet and nothing becomes readable twice.
   * Returns false, changing nothing, unless `earlier` advances exactly to `origin`.
   */
  extendBackwards(
    originIteration: number,
    originChainKey: Uint8Array,
    earlierIteration: number,
    earlierChainKey: Uint8Array,
  ): boolean {
    if (
      !Number.isInteger(originIteration) ||
      !Number.isInteger(earlierIteration) ||
      earlierIteration < 0 ||
      earlierIteration >= originIteration ||
      originIteration - earlierIteration > SENDER_KEY_MAX_STORED_SKIPPED_KEYS ||
      originChainKey.length !== 32 ||
      earlierChainKey.length !== 32
    ) {
      return false;
    }
    let chainKey = earlierChainKey;
    const messageKeys: Array<[number, Uint8Array]> = [];
    for (let number = earlierIteration; number < originIteration; number++) {
      const [nextChainKey, messageKey] = deriveMessageKey(chainKey);
      messageKeys.push([number, messageKey]);
      chainKey = nextChainKey;
    }
    if (!bytesEqual32(chainKey, originChainKey)) return false;
    for (const [number, messageKey] of messageKeys) {
      if (!this.skippedMessageKeys.has(number)) {
        this.skippedMessageKeys.set(number, messageKey);
      }
    }
    this.pruneSkipped();
    return true;
  }

  private pruneSkipped(): void {
    if (this.skippedMessageKeys.size <= SENDER_KEY_MAX_STORED_SKIPPED_KEYS) {
      return;
    }

    const keys = Array.from(this.skippedMessageKeys.keys()).sort(
      (a, b) => a - b,
    );
    const toRemove =
      this.skippedMessageKeys.size - SENDER_KEY_MAX_STORED_SKIPPED_KEYS;
    for (const k of keys.slice(0, toRemove)) {
      this.skippedMessageKeys.delete(k);
    }
  }
}
