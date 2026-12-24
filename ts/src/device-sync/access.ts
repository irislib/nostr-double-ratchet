interface Known {
  /** When this device first saw the other one. */
  since: number;
  /** This device had nothing yet, so the other one is where the history comes from. */
  earlier?: true;
  /** When it wrote its latest hello. With one, it runs this app and can use an answer. */
  heard?: number;
  /** It lets this device read everything it has. */
  open?: true;
  /** The person's answer about sending it what came before `since`. */
  shared?: boolean;
}
export interface DeviceAccessData { devices?: Record<string, Known> }

/**
 * What this device lets each other device of the same person read, and what it takes
 * from them. Keep `data` with the private state: forgetting it only means asking again.
 */
export class DeviceAccess {
  private devices: Map<string, Known>;

  constructor(data: DeviceAccessData = {}) {
    this.devices = new Map(Object.entries(data.devices ?? {}).map(([device, known]) => [device, { ...known }]));
  }

  get data(): DeviceAccessData {
    return {
      devices: Object.fromEntries([...this.devices].map(([device, known]) => [device, { ...known }])),
    };
  }

  /**
   * Follows the signed device list. `others` leaves out this device; `empty` says this
   * device has no history of its own yet, so a device it sees now is trusted to fill it.
   * Returns whether anything changed.
   */
  follow(others: readonly string[], empty: boolean, now: number): boolean {
    let changed = false;
    for (const device of this.devices.keys()) {
      if (!others.includes(device)) {
        this.devices.delete(device);
        changed = true;
      }
    }
    for (const device of others) {
      if (this.devices.has(device)) continue;
      this.devices.set(device, { since: now, ...(empty && { earlier: true as const }) });
      changed = true;
    }
    return changed;
  }

  /**
   * The device said hello at `at`, in milliseconds by its own clock, and lets this one ask
   * for records from `since` on. Messages can overtake each other: on `false` the hello is
   * older than the last one, or not from a listed device, and must not be handled.
   */
  heard(device: string, since: number, at: number): boolean {
    const known = this.devices.get(device);
    if (!known || known.heard !== undefined && at < known.heard) return false;
    known.heard = at;
    if (since === 0) known.open = true;
    else delete known.open;
    return true;
  }

  /**
   * When this device first saw `device`. What it sends from before that is history, not
   * news, so an app can save it without alerting anyone.
   */
  since(device: string): number | undefined {
    return this.devices.get(device)?.since;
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
      .filter(([, known]) => known.heard !== undefined && !known.earlier && known.shared === undefined)
      .map(([device, known]) => ({ device, since: known.since }));
  }

  /** Devices that were refused earlier history. The person may still change their mind. */
  declined(): string[] {
    return [...this.devices].filter(([, known]) => known.shared === false).map(([device]) => device);
  }

  /**
   * Whether earlier history is still to come: another device was here before this one,
   * and none of those has opened its history yet.
   */
  waiting(): boolean {
    const earlier = [...this.devices.values()].filter(known => known.earlier);
    return earlier.length > 0 && earlier.every(known => !known.open);
  }

  /** The person's answer. Returns whether the device is on the list. */
  answer(device: string, share: boolean): boolean {
    const known = this.devices.get(device);
    if (known) known.shared = share;
    return !!known;
  }
}
