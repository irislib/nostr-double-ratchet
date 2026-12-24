import { createHash } from "node:crypto";
import { Reconciliation } from "nostr-pubsub-reconcile";
import {
  DeviceAccess, DeviceSync, parseDeviceSyncPacket, type DeviceSyncEntry, type DeviceSyncLimits, type DeviceSyncPacket,
} from "../src/device-sync/index";

export interface Note { at: number; text: string }
export const note = (at: number, text = `note ${at}`): [string, Note] =>
  [createHash("sha256").update(JSON.stringify(["note", at, text])).digest("hex"), { at, text }];
export const range = (from: number, to: number) => Array.from({ length: Math.max(0, to - from) }, (_, i) => from + i);

/** One device with its notes; `outbox` holds what it sent, as text. */
export class Device {
  notes: Map<string, Note>;
  access = new DeviceAccess();
  removed = new Set<string>();
  /** This device deletes notes from before this time. */
  keepsFrom = 0;
  outbox: string[] = [];
  now = 0;
  private hellos = 0;
  sync: DeviceSync;

  constructor(other: string, times: number[], limits: Partial<DeviceSyncLimits> = {}) {
    this.notes = new Map(times.map((at) => note(at)));
    this.access.follow([other], false, 0);
    this.sync = new DeviceSync({
      authorized: (device) => !this.removed.has(device),
      grants: (device) => this.access.grants(device) ?? Number.MAX_SAFE_INTEGER,
      accepts: (device) => Math.max(this.access.accepts(device) ?? Number.MAX_SAFE_INTEGER, this.keepsFrom),
      list: () => [...this.notes].map(([id, { at }]) => ({ id, at })),
      load: async (_device, _scope, ids) => ids.flatMap((id) => this.notes.get(id) ?? []),
      identify: (_scope, record): DeviceSyncEntry | undefined => {
        const { at, text } = record as Note;
        return Number.isSafeInteger(at) && typeof text === "string" ? { id: note(at, text)[0], at } : undefined;
      },
      save: (_device, _scope, records) => (records as Note[]).filter(({ at, text }) => {
        const [id, value] = note(at, text), fresh = !this.notes.has(id);
        this.notes.set(id, value);
        return fresh;
      }).length,
      send: (_device, packet) => void this.outbox.push(JSON.stringify(packet)),
    }, ["notes"], Reconciliation, limits, () => this.now);
  }

  get times(): number[] {
    return [...this.notes.values()].map(({ at }) => at).sort((a, b) => a - b);
  }

  async receive(from: string, text: string): Promise<void> {
    const packet = parseDeviceSyncPacket(text);
    if (!packet) throw new Error(`A device sent something it would not read: ${text.slice(0, 200)}`);
    if (packet.type === "hello" && !this.access.heard(from, packet.since, ++this.hellos)) throw new Error("Unheard");
    await this.sync.receive(from, packet);
  }

  async deliver(from: string, packet: DeviceSyncPacket): Promise<void> {
    await this.receive(from, JSON.stringify(packet));
  }

  sent(): string[] {
    return this.outbox.splice(0);
  }
}
