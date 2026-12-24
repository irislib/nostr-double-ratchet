/**
 * Inner kind for apps that carry packets in double-ratchet messages. Clients that do
 * not know it ignore it, so a packet never shows up as something a person wrote.
 */
export const DEVICE_SYNC_KIND = 10470;
export const MAX_IDS = 32;
const MAX_SCOPES = 16;

/**
 * One record as two devices compare it: its SHA-256 identity in lowercase hex and a
 * time in seconds that belongs to that identity.
 */
export interface DeviceSyncEntry { id: string; at: number }
/** Inclusive times, in seconds. */
export interface DeviceSyncWindow { since: number; until: number }

export type DeviceSyncPacket =
  /** "You may ask me for records from `since` on." With `ask`, also "what about you?" */
  | { type: "hello"; v: 1; since: number; scopes: string[]; ask?: true }
  /** `prefix` compares only identities that start like this, when a list is too long at once. */
  | { type: "historyOpen"; v: 1; session: string; scope: string; since: number; until: number; prefix?: string; frame: string }
  | { type: "historyFrame"; v: 1; session: string; frame: string }
  | { type: "historyNeed"; v: 1; session: string; ids: string[] }
  /** `requested` names the asked-for records this packet settles, sent or withheld. */
  | { type: "historyRecords"; v: 1; session: string; records: unknown[]; requested: string[] }
  | { type: "historyOverflow"; v: 1; session: string }
  | { type: "historyDone"; v: 1; session: string };

const HEX = /^[0-9a-f]*$/;
const text = (value: unknown, pattern: RegExp): value is string =>
  typeof value === "string" && pattern.test(value);
const time = (value: unknown): value is number => Number.isSafeInteger(value) && (value as number) >= 0;
const session = (value: unknown): value is string => text(value, /^[0-9a-f]{32}$/);
const scope = (value: unknown): value is string => text(value, /^[a-z-]{1,32}$/);
const frame = (value: unknown): value is string =>
  text(value, HEX) && value.length > 0 && value.length <= 131_072 && value.length % 2 === 0;
const ids = (value: unknown): value is string[] =>
  Array.isArray(value) && value.length > 0 && value.length <= MAX_IDS &&
  value.every((id) => text(id, /^[0-9a-f]{64}$/)) && new Set(value).size === value.length;

/** Reads a packet from another device. Anything malformed or of a later version is `undefined`. */
export function parseDeviceSyncPacket(input: string): DeviceSyncPacket | undefined {
  let p: Record<string, unknown>;
  try {
    p = JSON.parse(input);
  } catch {
    return;
  }
  if (!p || typeof p !== "object" || p.v !== 1) return;
  if (p.type === "hello") {
    if (!time(p.since) || !Array.isArray(p.scopes) || p.scopes.length > MAX_SCOPES || !p.scopes.every(scope)) return;
    return { type: "hello", v: 1, since: p.since, scopes: p.scopes, ...(p.ask === true && { ask: true as const }) };
  }
  if (!session(p.session)) return;
  const base = { v: 1 as const, session: p.session };
  switch (p.type) {
    case "historyOpen":
      if (!scope(p.scope) || !time(p.since) || !time(p.until) || p.since > p.until || !frame(p.frame) ||
        (p.prefix !== undefined && !text(p.prefix, /^[0-9a-f]{1,64}$/))) return;
      return { type: p.type, ...base, scope: p.scope, since: p.since, until: p.until,
        ...(p.prefix !== undefined && { prefix: p.prefix as string }), frame: p.frame };
    case "historyFrame":
      return frame(p.frame) ? { type: p.type, ...base, frame: p.frame } : undefined;
    case "historyNeed":
      return ids(p.ids) ? { type: p.type, ...base, ids: p.ids } : undefined;
    case "historyRecords":
      if (!ids(p.requested) || !Array.isArray(p.records) || p.records.length > p.requested.length) return;
      return { type: p.type, ...base, records: p.records, requested: p.requested };
    case "historyOverflow":
    case "historyDone":
      return { type: p.type, ...base };
  }
}

export const toHex = (bytes: Uint8Array): string =>
  Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
export const fromHex = (value: string): Uint8Array =>
  Uint8Array.from({ length: value.length / 2 }, (_, at) => parseInt(value.slice(at * 2, at * 2 + 2), 16));
