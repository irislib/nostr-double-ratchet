import {
  fromHex, MAX_IDS, toHex, type DeviceSyncEntry, type DeviceSyncPacket, type DeviceSyncWindow,
} from "./packet.js";

/** Clocks of two devices may differ this much. */
const SKEW = 300;

/** One Negentropy comparison. `Reconciliation` from `nostr-pubsub-reconcile` fits as it is. */
export interface DeviceSyncComparison {
  initiate(options?: { fingerprintFirst?: boolean }): Promise<Uint8Array>;
  respond(frame: Uint8Array): Promise<Uint8Array>;
  reconcile(frame: Uint8Array): Promise<{ next?: Uint8Array; need: Uint8Array[] }>;
}
/** The class itself, passed in so that apps without device sync do not load it. */
export type DeviceSyncComparisonClass = new (
  records: { id: Uint8Array; timestamp: bigint }[],
  window: { since: bigint; until: bigint },
  limits: { maxRecords: number; maxFrameBytes: number },
) => DeviceSyncComparison;

type Maybe<T> = T | Promise<T>;
/**
 * What an app plugs in. Every call names the other device, so an app can leave a
 * record out for one device and not for another.
 */
export interface DeviceSyncHost {
  /** Whether the device is still on the person's signed device list. */
  authorized(device: string): boolean;
  /** The earliest record this device may ask for. */
  grants(device: string): number;
  /** The earliest record to take from this device. Raise it for a scope that this device
   * keeps for a limited time, so that what it deleted is not sent again. */
  accepts(device: string, scope: string): number;
  list(device: string, scope: string, window: DeviceSyncWindow): Maybe<DeviceSyncEntry[]>;
  /** The records behind `ids`; leaving one out withholds it. */
  load(device: string, scope: string, ids: string[]): Maybe<unknown[]>;
  /** Checks a received record and works out its identity from its contents. */
  identify(scope: string, record: unknown): Maybe<DeviceSyncEntry | undefined>;
  /** Stores checked records and returns how many were news. */
  save(device: string, scope: string, records: unknown[]): Maybe<number>;
  /** Delivers to this one device and to no other. */
  send(device: string, packet: DeviceSyncPacket): Maybe<void>;
}

export interface DeviceSyncLimits {
  /** The longest list compared in one go. A longer one is split by identity. */
  records: number;
  /** Keeps a packet, encrypted and encoded, under what message servers accept. */
  packetBytes: number;
  /** One record alone may take this much; a larger one is withheld, because a message
   * server that refuses its packet would hold up everything after it. */
  recordBytes: number;
  frameBytes: number;
  /** How many requests of 32 records wait for an answer at once. */
  requests: number;
  /** Seconds without an answer before asking again. */
  retryAfter: number;
  retries: number;
  /** Seconds an idle answer is kept ready for the other device. */
  keep: number;
}
const LIMITS: DeviceSyncLimits = {
  records: 100_000, packetBytes: 16 * 1024, recordBytes: 22 * 1024, frameBytes: 8 * 1024,
  requests: 4, retryAfter: 20, retries: 3, keep: 300,
};

/** How far copying from another device has come. */
export interface DeviceSyncOutcome {
  running: boolean;
  received: number;
  /** Compared to the end, with nothing withheld. */
  complete: boolean;
  since: number;
}

interface Run { since: number; prefixes: string[]; received: number; withheld: boolean; retries: number }
interface Asking extends Run {
  device: string;
  scope: string;
  session: string;
  until: number;
  prefix: string;
  engine: DeviceSyncComparison;
  compared: boolean;
  missing: string[];
  requested: Set<string>;
  seen: Set<string>;
  active: number;
}
interface Answering {
  device: string;
  scope: string;
  session: string;
  since: number;
  engine: DeviceSyncComparison;
  offered: Map<string, number>;
  given: Set<string>;
  active: number;
}
const bytes = (value: unknown) => new TextEncoder().encode(JSON.stringify(value)).length;
const within = (window: DeviceSyncWindow, at: number) => at >= window.since && at <= window.until;

/** Compares and copies records between this device and the person's other ones. */
export class DeviceSync {
  private limits: DeviceSyncLimits;
  private asking = new Map<string, Asking>();
  private answering = new Map<string, Answering>();
  private outcomes = new Map<string, DeviceSyncOutcome>();
  private work: Promise<unknown> = Promise.resolve();

  constructor(
    private host: DeviceSyncHost,
    private scopes: readonly string[],
    private Comparison: DeviceSyncComparisonClass,
    limits: Partial<DeviceSyncLimits> = {},
    private now: () => number = () => Math.floor(Date.now() / 1000),
  ) {
    this.limits = { ...LIMITS, ...limits };
  }

  /** Say hello when the app starts, comes back after a break, or a grant changes. */
  hello(device: string, ask = true): Promise<void> {
    return this.serial(() => this.greet(device, ask));
  }

  outcome(device: string, scope: string): DeviceSyncOutcome {
    return { ...(this.outcomes.get(key(device, scope)) ?? { running: false, received: 0, complete: false, since: 0 }) };
  }

  get running(): boolean {
    return this.asking.size > 0;
  }

  /** Drops everything under way with a device, for example when it left the list. */
  forget(device: string): void {
    for (const states of [this.asking, this.answering, this.outcomes]) {
      for (const at of states.keys()) if (at.startsWith(`${device} `)) states.delete(at);
    }
  }

  /** Handles a packet from another device and answers it. */
  receive(device: string, packet: DeviceSyncPacket): Promise<void> {
    return this.serial(async () => {
      if (!this.host.authorized(device)) return this.forget(device);
      switch (packet.type) {
        case "hello": {
          if (packet.ask) await this.greet(device, false);
          for (const scope of this.scopes) {
            if (!packet.scopes.includes(scope)) continue;
            await this.ask(device, scope, Math.max(packet.since, this.host.accepts(device, scope)));
          }
          return;
        }
        case "historyOpen":
          return this.answer(device, packet);
        case "historyFrame":
          return this.frame(device, packet.session, packet.frame);
        case "historyNeed":
          return this.give(device, packet.session, packet.ids);
        case "historyRecords":
          return this.take(device, packet.session, packet.records, packet.requested);
        case "historyOverflow":
          return this.divide(device, packet.session);
        case "historyDone": {
          const state = find(this.answering, device, packet.session);
          if (state) this.answering.delete(key(device, state.scope));
        }
      }
    });
  }

  /**
   * Asks again where an answer got lost and drops what went quiet. Call it now and then
   * while `running`, and before showing an outcome.
   */
  poll(): Promise<void> {
    return this.serial(async () => {
      const now = this.now();
      for (const [at, state] of this.answering) if (now - state.active >= this.limits.keep) this.answering.delete(at);
      for (const [at, state] of [...this.asking]) {
        if (now - state.active < this.limits.retryAfter) continue;
        this.asking.delete(at);
        if (!this.host.authorized(state.device) || state.retries >= this.limits.retries) this.stopped(at);
        else await this.open(state.device, state.scope, { ...run(state), prefixes: [state.prefix, ...state.prefixes], retries: state.retries + 1 });
      }
    });
  }

  private serial<T>(task: () => Promise<T>): Promise<T> {
    const result = this.work.then(task);
    this.work = result.catch(() => {});
    return result;
  }

  private async greet(device: string, ask: boolean): Promise<void> {
    await this.host.send(device, {
      type: "hello", v: 1, since: this.host.grants(device), scopes: [...this.scopes], ...(ask && { ask: true as const }),
    });
  }

  private stopped(at: string): void {
    const outcome = this.outcomes.get(at);
    if (outcome) outcome.running = false;
  }

  private async ask(device: string, scope: string, since: number): Promise<void> {
    const at = key(device, scope), state = this.asking.get(at);
    // Two devices that start together both say hello and both answer: once is enough.
    // A different start means the other device changed or corrected what it grants.
    if (state && state.since === since && this.now() - state.active < 5) return;
    this.asking.delete(at);
    await this.open(device, scope, { since, prefixes: [""], received: 0, withheld: false, retries: 0 });
  }

  private async open(device: string, scope: string, next: Run): Promise<void> {
    const at = key(device, scope), now = this.now();
    const window = { since: next.since, until: Math.max(now + SKEW, next.since) };
    const prefixes = [...next.prefixes];
    while (prefixes.length) {
      const prefix = prefixes.shift()!;
      const engine = this.engine(await this.list(device, scope, window, prefix), window);
      if (!engine) {
        if (!split(prefixes, prefix)) break;
        continue;
      }
      const frame = await engine.initiate({ fingerprintFirst: true });
      const session = toHex(crypto.getRandomValues(new Uint8Array(16)));
      this.outcomes.set(at, { running: true, received: next.received, complete: false, since: window.since });
      this.asking.set(at, {
        ...next, device, scope, session, until: window.until, prefix, prefixes, engine, compared: false,
        missing: [], requested: new Set(), seen: new Set(), active: now,
      });
      return this.host.send(device, {
        type: "historyOpen", v: 1, session, scope, ...window, ...(prefix && { prefix }), frame: toHex(frame),
      });
    }
    this.stopped(at);
  }

  private async list(device: string, scope: string, window: DeviceSyncWindow, prefix: string): Promise<DeviceSyncEntry[]> {
    return (await this.host.list(device, scope, window))
      .filter((entry) => within(window, entry.at) && entry.id.startsWith(prefix));
  }

  /** Nothing when the list is too long to compare at once. */
  private engine(entries: DeviceSyncEntry[], window: DeviceSyncWindow): DeviceSyncComparison | undefined {
    if (entries.length > this.limits.records) return;
    return new this.Comparison(
      entries.map((entry) => ({ id: fromHex(entry.id), timestamp: BigInt(entry.at) })),
      { since: BigInt(window.since), until: BigInt(window.until) },
      { maxRecords: this.limits.records, maxFrameBytes: this.limits.frameBytes },
    );
  }

  private async answer(device: string, packet: DeviceSyncPacket & { type: "historyOpen" }): Promise<void> {
    const { scope, session } = packet, window = { since: packet.since, until: packet.until };
    if (!this.scopes.includes(scope) || window.until > this.now() + 2 * SKEW) return;
    // It asks for more than it may have: tell it where its share begins.
    if (window.since < this.host.grants(device)) return this.greet(device, false);
    const entries = await this.list(device, scope, window, packet.prefix ?? "");
    const engine = this.engine(entries, window);
    if (!engine) return this.host.send(device, { type: "historyOverflow", v: 1, session });
    let frame: Uint8Array;
    try {
      frame = await engine.respond(fromHex(packet.frame));
    } catch {
      return;
    }
    this.answering.set(key(device, scope), {
      device, scope, session, since: window.since, engine, given: new Set(), active: this.now(),
      offered: new Map(entries.map((entry) => [entry.id, entry.at])),
    });
    await this.host.send(device, { type: "historyFrame", v: 1, session, frame: toHex(frame) });
  }

  private async frame(device: string, session: string, frame: string): Promise<void> {
    const answering = find(this.answering, device, session);
    if (answering) {
      answering.active = this.now();
      let reply: Uint8Array;
      try {
        reply = await answering.engine.respond(fromHex(frame));
      } catch {
        return;
      }
      return this.host.send(device, { type: "historyFrame", v: 1, session, frame: toHex(reply) });
    }
    const state = find(this.asking, device, session);
    // A repeated frame would confuse the comparison; a lost one is asked for again.
    if (!state || state.compared) return;
    let step: { next?: Uint8Array; need: Uint8Array[] };
    try {
      step = await state.engine.reconcile(fromHex(frame));
    } catch {
      return;
    }
    state.active = this.now();
    state.compared = !step.next;
    for (const id of step.need.map(toHex)) {
      if (!id.startsWith(state.prefix) || state.seen.has(id)) continue;
      state.seen.add(id);
      state.missing.push(id);
    }
    if (step.next) return this.host.send(device, { type: "historyFrame", v: 1, session, frame: toHex(step.next) });
    await this.advance(state);
  }

  /** Asks for the next records, or finishes this list and starts the next. */
  private async advance(state: Asking): Promise<void> {
    const { device, scope, session } = state, at = key(device, scope);
    while (state.missing.length && state.requested.size + MAX_IDS <= this.limits.requests * MAX_IDS) {
      const ids = state.missing.splice(0, MAX_IDS);
      for (const id of ids) state.requested.add(id);
      await this.host.send(device, { type: "historyNeed", v: 1, session, ids });
    }
    if (!state.compared || state.missing.length || state.requested.size) return;
    this.asking.delete(at);
    await this.host.send(device, { type: "historyDone", v: 1, session });
    if (state.prefixes.length) return this.open(device, scope, { ...run(state), retries: 0 });
    this.outcomes.set(at, { running: false, received: state.received, complete: !state.withheld, since: state.since });
  }

  private async give(device: string, session: string, ids: string[]): Promise<void> {
    const state = find(this.answering, device, session);
    if (!state) return;
    // What was allowed when the session opened may have been taken back since.
    if (state.since < this.host.grants(device) || ids.some((id) => !state.offered.has(id) || state.given.has(id))) {
      this.answering.delete(key(device, state.scope));
      return;
    }
    state.active = this.now();
    for (const id of ids) state.given.add(id);
    const open = new Set(ids);
    let records: unknown[] = [], settled: string[] = [], size = 0;
    const flush = async () => {
      if (settled.length) await this.host.send(device, { type: "historyRecords", v: 1, session, records, requested: settled });
      records = []; settled = []; size = 0;
    };
    for (const record of await this.host.load(device, state.scope, ids)) {
      const entry = await this.host.identify(state.scope, record), length = bytes(record);
      if (!entry || length > this.limits.recordBytes || state.offered.get(entry.id) !== entry.at || !open.delete(entry.id)) continue;
      // An identity takes about 70 bytes next to the record it belongs to.
      if (size + length + 70 > this.limits.packetBytes - 200) await flush();
      size += length + 70;
      records.push(record);
      settled.push(entry.id);
    }
    settled.push(...open);
    await flush();
  }

  private async take(device: string, session: string, received: unknown[], requested: string[]): Promise<void> {
    const state = find(this.asking, device, session);
    if (!state || requested.some((id) => !state.requested.has(id))) return;
    const window = { since: Math.max(state.since, this.host.accepts(device, state.scope)), until: state.until };
    const open = new Set(requested), records: unknown[] = [];
    for (const record of received) {
      const entry = await this.host.identify(state.scope, record);
      if (entry && within(window, entry.at) && open.delete(entry.id)) records.push(record);
    }
    if (open.size) state.withheld = true;
    for (const id of requested) state.requested.delete(id);
    state.active = this.now();
    state.retries = 0;
    if (records.length) state.received += await this.host.save(device, state.scope, records);
    const outcome = this.outcomes.get(key(device, state.scope));
    if (outcome) outcome.received = state.received;
    await this.advance(state);
  }

  private async divide(device: string, session: string): Promise<void> {
    const state = find(this.asking, device, session);
    if (!state) return;
    const at = key(device, state.scope);
    this.asking.delete(at);
    if (!split(state.prefixes, state.prefix)) return this.stopped(at);
    await this.open(device, state.scope, { ...run(state), retries: 0 });
  }
}

const key = (device: string, scope: string) => `${device} ${scope}`;
const run = ({ since, prefixes, received, withheld, retries }: Run): Run => ({ since, prefixes, received, withheld, retries });

function split(prefixes: string[], prefix: string): boolean {
  if (prefix.length >= 8 || prefixes.length + 16 > 1024) return false;
  prefixes.unshift(...[..."0123456789abcdef"].map((digit) => prefix + digit));
  return true;
}

function find<T extends { device: string; session: string }>(
  states: Map<string, T>, device: string, session: string,
): T | undefined {
  return [...states.values()].find((state) => state.device === device && state.session === session);
}
