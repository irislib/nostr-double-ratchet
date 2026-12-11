import { sha256 } from "@noble/hashes/sha256";
import * as nip44 from "nostr-tools/nip44";
import { base64Encode } from "../base64.js";

const EMPTY_SHA256 = sha256.create()._cloneInto();

/** Reusable zero-allocation HMAC-SHA256 scratchpad for keys up to 64 bytes. */
export class HmacSha256Scratch {
  private readonly iBase = EMPTY_SHA256._cloneInto();
  private readonly oBase = EMPTY_SHA256._cloneInto();
  private readonly work = EMPTY_SHA256._cloneInto();
  private readonly pad = new Uint8Array(64);

  setKey(key: Uint8Array): void {
    const pad = this.pad;
    let keyBytes = key;
    if (key.length > 64) {
      keyBytes = new Uint8Array(32);
      EMPTY_SHA256._cloneInto(this.work).update(key).digestInto(keyBytes);
    }
    pad.fill(0x36);
    for (let i = 0; i < keyBytes.length; i++) pad[i] ^= keyBytes[i];
    EMPTY_SHA256._cloneInto(this.iBase).update(pad);
    pad.fill(0x5c);
    for (let i = 0; i < keyBytes.length; i++) pad[i] ^= keyBytes[i];
    EMPTY_SHA256._cloneInto(this.oBase).update(pad);
    pad.fill(0);
    if (keyBytes !== key) keyBytes.fill(0);
  }

  digest1Into(a: Uint8Array, out: Uint8Array): void {
    this.iBase._cloneInto(this.work).update(a).digestInto(out);
    this.oBase._cloneInto(this.work).update(out).digestInto(out);
  }

  digest2Into(a: Uint8Array, b: Uint8Array, out: Uint8Array): void {
    this.iBase._cloneInto(this.work).update(a).update(b).digestInto(out);
    this.oBase._cloneInto(this.work).update(out).digestInto(out);
  }

  destroy(): void {
    this.iBase.destroy();
    this.oBase.destroy();
    this.work.destroy();
    this.pad.fill(0);
  }
}

/** Prepare one NIP-44 v2 envelope for multiple sender-key trials. This is only
 * a negative filter: a MAC match still uses the canonical decryptor, including
 * its authentication, padding and version checks, before accepting plaintext.
 * No key, plaintext or prepared envelope survives the current search call.
 */
export function senderKeyTrial(ciphertextBytes: Uint8Array): (key: Uint8Array) => string | null {
  if (ciphertextBytes.length < 99 || ciphertextBytes[0] !== 2) {
    throw new Error("Invalid sender-key NIP-44 payload");
  }
  const nonce = ciphertextBytes.subarray(1, 33);
  const authenticated = ciphertextBytes.subarray(1, -32);
  const mac = ciphertextBytes.subarray(-32);
  const nonce1 = new Uint8Array(33);
  const nonce2 = new Uint8Array(33);
  const nonce3 = new Uint8Array(33);
  nonce1.set(nonce); nonce1[32] = 1;
  nonce2.set(nonce); nonce2[32] = 2;
  nonce3.set(nonce); nonce3[32] = 3;
  const t1 = new Uint8Array(32);
  const t2 = new Uint8Array(32);
  const t3 = new Uint8Array(32);
  const hmacKey = new Uint8Array(32);
  const calculated = new Uint8Array(32);
  const scratch = new HmacSha256Scratch();
  let payload: string | undefined;
  return key => {
    // NIP-44 v2 expands 76 bytes: ChaCha key[0:32], nonce[32:44],
    // HMAC key[44:76] = T2[12:32] || T3[0:12]. Authenticate nonce || ciphertext.
    scratch.setKey(key);
    scratch.digest1Into(nonce1, t1);
    scratch.digest2Into(t1, nonce2, t2);
    scratch.digest2Into(t2, nonce3, t3);
    hmacKey.set(t2.subarray(12), 0);
    hmacKey.set(t3.subarray(0, 12), 20);
    scratch.setKey(hmacKey);
    scratch.digest1Into(authenticated, calculated);
    let difference = 0;
    for (let i = 0; i < 32; i++) difference |= calculated[i] ^ mac[i];
    t1.fill(0);
    t2.fill(0);
    t3.fill(0);
    hmacKey.fill(0);
    calculated.fill(0);
    scratch.destroy();
    if (difference !== 0) return null;
    payload ??= base64Encode(ciphertextBytes);
    return nip44.v2.decrypt(payload, key);
  };
}
