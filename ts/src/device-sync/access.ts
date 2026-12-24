interface Known {
  /** When this device first saw the other one. */
  since: number;
  /** It was there before this device was, so it is where the history comes from. */
  earlier?: true;
  /** It has said hello, so it runs this app and can use an answer. */
  heard?: true;
  shared?: boolean;
}
export interface DeviceAccessData { started?: boolean; devices?: Record<string, Known> }

/**
 * What this device lets each other device of the same person read, and what it takes
 * from them. Keep `data` with the private state: forgetting it only means asking again.
 */
export class DeviceAccess {
  private started: boolean;
  private devices: Map<string, Known>;

  constructor(data: DeviceAccessData = {}) {
    this.started = data.started === true;
    this.devices = new Map(Object.entries(data.devices ?? {}).map(([device, known]) => [device, { ...known }]));
  }

  get data(): DeviceAccessData {
    return {
      started: this.started,
      devices: Object.fromEntries([...this.devices].map(([device, known]) => [device, { ...known }])),
    };
  }

  /**
   * Follows the signed device list. `others` leaves out this device; `empty` says this
   * device has no history of its own yet. Returns whether anything changed.
   */
  follow(others: readonly string[], empty: boolean, now: number): boolean {
    const joining = !this.started && empty;
    let changed = !this.started;
    this.started = true;
    for (const device of this.devices.keys()) {
      if (!others.includes(device)) {
        this.devices.delete(device);
        changed = true;
      }
    }
    for (const device of others) {
      if (this.devices.has(device)) continue;
      this.devices.set(device, { since: now, ...(joining && { earlier: true as const }) });
      changed = true;
    }
    return changed;
  }

  /** The device said hello. Returns whether that is news. */
  heard(device: string): boolean {
    const known = this.devices.get(device);
    if (!known || known.heard) return false;
    known.heard = true;
    return true;
  }

  /** The earliest record this device hands to `device`, or nothing when it is not on the list. */
  grants(device: string): number | undefined {
    const known = this.devices.get(device);
    return known && (known.shared ? 0 : known.since);
  }

  /** The earliest record this device takes from `device`. */
  accepts(device: string): number | undefined {
    const known = this.devices.get(device);
    return known && (known.earlier || known.shared ? 0 : known.since);
  }

  /**
   * Newer devices that could use earlier history and that nobody has decided about.
   * Each comes with the time before which it gets nothing.
   */
  asking(): { device: string; since: number }[] {
    return [...this.devices]
      .filter(([, known]) => known.heard && !known.earlier && known.shared === undefined)
      .map(([device, known]) => ({ device, since: known.since }));
  }

  /** Devices that were here before this one, so earlier history can come from them. */
  earlier(): string[] {
    return [...this.devices].filter(([, known]) => known.earlier).map(([device]) => device);
  }

  /** The person's answer. Returns whether the device is on the list. */
  answer(device: string, share: boolean): boolean {
    const known = this.devices.get(device);
    if (known) known.shared = share;
    return !!known;
  }
}
