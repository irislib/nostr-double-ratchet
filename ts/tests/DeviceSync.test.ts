import { describe, expect, it } from "vitest";
import { DEVICE_SYNC_KIND, DeviceAccess, parseDeviceSyncPacket } from "../src/device-sync/index";
import { DEFAULT_DURABLE_SESSION_KINDS } from "../src/session-manager/durableSessionEvents";
import { Device, note, range } from "./DeviceSync.support";

/** Passes packets between two devices until both are quiet. */
async function run(a: Device, b: Device, random?: () => number): Promise<{ count: number; largest: number }> {
  const queue: [Device, string, string][] = [];
  let count = 0, largest = 0;
  const collect = () => {
    for (const [from, name, to] of [[a, "a", b], [b, "b", a]] as const) {
      for (const text of from.sent()) {
        largest = Math.max(largest, new TextEncoder().encode(text).length);
        if (!random || random() > 0.08) queue.push([to, name, text]);
      }
    }
  };
  for (collect(); queue.length; collect()) {
    const [[to, from, text]] = queue.splice(random ? Math.floor(random() * queue.length) : 0, 1);
    await to.receive(from, text);
    if (++count > 50_000) throw new Error("The devices never stop talking.");
  }
  return { count, largest };
}
const at = (now: number, ...devices: Device[]) => devices.forEach((device) => { device.now = now; });
const ids = (device: Device) => [...device.notes.keys()].sort();

describe("device sync", () => {
  it("gives each device what the other had, and costs little when nothing changed", async () => {
    const a = new Device("b", range(0, 70)), b = new Device("a", range(60, 90));
    at(1000, a, b);
    await a.sync.hello("b");
    await run(a, b);
    expect(ids(a)).toHaveLength(90);
    expect(ids(a)).toEqual(ids(b));
    expect(b.sync.outcome("a", "notes")).toEqual({ running: false, received: 60, complete: true, since: 0 });
    at(2000, a, b);
    await a.sync.hello("b");
    expect((await run(a, b)).count).toBeLessThanOrEqual(8);
  });

  it("gives a new device earlier records only after a yes", async () => {
    const a = new Device("b", range(0, 40)), b = new Device("a", []);
    at(1000, a, b);
    a.access = new DeviceAccess();
    a.access.follow(["b"], false, 35);
    b.access = new DeviceAccess();
    b.access.follow(["a"], true, 35);
    await b.sync.hello("a");
    await run(a, b);
    expect(b.times).toEqual(range(35, 40));
    expect(a.access.asking()).toEqual([{ device: "b", since: 35 }]);
    expect(b.access.asking()).toEqual([]);
    expect([a.access.waiting(), b.access.waiting()]).toEqual([false, true]);
    a.access.answer("b", false);
    expect(a.access.declined()).toEqual(["b"]);
    a.access.answer("b", true);
    await a.sync.hello("b");
    await run(a, b);
    expect(ids(b)).toEqual(ids(a));
    expect([a.access.declined(), a.access.asking(), b.access.waiting()]).toEqual([[], [], false]);
    expect([b.access.since("a"), b.access.since("c")]).toEqual([35, undefined]);
  });

  it("takes nothing from before a newcomer was seen", async () => {
    const a = new Device("b", range(0, 10)), b = new Device("a", range(0, 60));
    at(1000, a, b);
    a.access = new DeviceAccess();
    a.access.follow(["b"], false, 50);
    await a.sync.hello("b");
    await run(a, b);
    expect(a.times).toEqual([...range(0, 10), ...range(50, 60)]);
  });

  it("corrects a request for too much", async () => {
    const a = new Device("b", range(0, 40)), b = new Device("a", []);
    at(1000, a, b);
    a.access = new DeviceAccess();
    a.access.follow(["b"], false, 30);
    await b.deliver("a", { type: "hello", v: 1, since: 0, scopes: ["notes"] });
    await run(a, b);
    expect(b.times).toEqual(range(30, 40));
    expect(b.sync.outcome("a", "notes").complete).toBe(true);
  });

  it("stops for a device that left the list", async () => {
    const a = new Device("b", range(0, 40)), b = new Device("a", []);
    at(1000, a, b);
    await a.sync.hello("b");
    for (const text of a.sent()) await b.receive("a", text);
    a.removed.add("b");
    await run(a, b);
    expect(b.times).toEqual([]);
  });

  it("copes with lost and shuffled packets", async () => {
    for (let seed = 1; seed <= 12; seed++) {
      let state = seed * 7919;
      const random = () => (state = (state * 48271) % 2147483647) / 2147483647;
      const a = new Device("b", range(0, 300)), b = new Device("a", range(280, 330));
      at(1000, a, b);
      await a.sync.hello("b");
      for (let round = 1; round < 200; round++) {
        await run(a, b, random);
        if (a.notes.size === 330 && b.notes.size === 330) break;
        at(1000 + round * 21, a, b);
        await a.sync.poll();
        await b.sync.poll();
        if (!a.sync.running && !b.sync.running) await a.sync.hello("b");
      }
      expect(ids(a)).toHaveLength(330);
      expect(ids(a)).toEqual(ids(b));
    }
  });

  it("splits long lists and keeps packets small", async () => {
    const a = new Device("b", range(0, 1500), { records: 100 }), b = new Device("a", range(1400, 1600), { records: 100 });
    at(5000, a, b);
    await a.sync.hello("b");
    const { largest } = await run(a, b);
    expect(ids(a)).toHaveLength(1600);
    expect(ids(a)).toEqual(ids(b));
    expect(largest).toBeLessThanOrEqual(17 * 1024);
  });

  it("reports a record that is too large instead of asking for it forever", async () => {
    const a = new Device("b", range(0, 5)), b = new Device("a", []);
    at(1000, a, b);
    for (const [id, value] of [note(5, "x".repeat(60_000)), note(6, "y".repeat(20_000))]) a.notes.set(id, value);
    await a.sync.hello("b");
    await run(a, b);
    expect(b.times).toEqual([0, 1, 2, 3, 4, 6]);
    expect(b.sync.outcome("a", "notes")).toMatchObject({ running: false, complete: false });
  });

  it("is not sent what it no longer keeps", async () => {
    const a = new Device("b", range(0, 60)), b = new Device("a", range(40, 50));
    b.keepsFrom = 40;
    for (const [time, received] of [[1000, 10], [2000, 0]]) {
      at(time, a, b);
      await a.sync.hello("b", false);
      await run(a, b);
      expect(b.times).toEqual(range(40, 60));
      expect(b.sync.outcome("a", "notes")).toMatchObject({ received, complete: true });
    }
  });

  it("refuses records nobody asked for", async () => {
    const b = new Device("a", []);
    at(1000, b);
    await b.deliver("a", { type: "hello", v: 1, since: 0, scopes: ["notes"] });
    const { session } = JSON.parse(b.sent()[0]);
    const [id, value] = note(1, "surprise");
    await b.deliver("a", { type: "historyRecords", v: 1, session, records: [value], requested: [id] });
    expect(b.times).toEqual([]);
  });

  it("does not read malformed packets", () => {
    const id = "ab".repeat(32), session = "00112233445566778899aabbccddeeff";
    const need = (change: object) => JSON.stringify({ type: "historyNeed", v: 1, session, ids: [id], ...change });
    expect(parseDeviceSyncPacket(need({}))).toEqual({ type: "historyNeed", v: 1, session, ids: [id] });
    for (const bad of [need({ ids: ["zz"] }), need({ v: 2 }), need({ ids: [id, id] }), need({ ids: [] }),
      need({ session: "0011" }), need({ type: "unknown" }), "[]", "null", "{",
      '{"type":"hello","v":1,"since":-1,"scopes":[]}', '{"type":"hello","v":1,"since":0,"scopes":["Not a scope"]}']) {
      expect(parseDeviceSyncPacket(bad), bad).toBeUndefined();
    }
  });

  it("still takes history from the older device after first seeing nobody", () => {
    const fresh = new DeviceAccess();
    fresh.follow([], true, 10);
    expect(fresh.follow(["old"], true, 20)).toBe(true);
    expect(fresh.heard("old", 20, 1)).toBe(true);
    expect([fresh.waiting(), fresh.accepts("old"), fresh.asking()]).toEqual([true, 0, []]);
    // Once it has something of its own, whoever comes next is the newcomer.
    fresh.follow(["old", "next"], false, 30);
    expect(fresh.accepts("next")).toBe(30);
  });

  it("does not take a yes back for a hello that was overtaken", () => {
    let fresh = new DeviceAccess();
    fresh.follow(["old"], true, 20);
    expect([fresh.heard("old", 0, 2_000), fresh.waiting()]).toEqual([true, false]);
    fresh = new DeviceAccess(JSON.parse(JSON.stringify(fresh.data)));
    // Written before the yes.
    expect([fresh.heard("old", 20, 1_989), fresh.waiting()]).toEqual([false, false]);
    expect([fresh.heard("old", 20, 2_001), fresh.waiting()]).toEqual([true, true]);
  });

  it("keeps answers across a restart and forgets a device that left", () => {
    let access = new DeviceAccess();
    expect(access.follow(["b", "c"], false, 10)).toBe(true);
    expect(access.follow(["b", "c"], false, 20)).toBe(false);
    expect(access.asking()).toEqual([]);
    expect([access.heard("b", 5, 100), access.heard("d", 5, 100)]).toEqual([true, false]);
    expect(access.answer("b", false)).toBe(true);
    access = new DeviceAccess(JSON.parse(JSON.stringify(access.data)));
    expect([access.grants("b"), access.accepts("b"), access.asking()]).toEqual([10, 10, []]);
    access.follow(["c"], false, 30);
    expect(access.grants("b")).toBeUndefined();
    access.follow(["b", "c"], false, 40);
    expect(access.grants("b")).toBe(40);
  });
});

it("travels under a kind that nothing else uses", () => {
  // Kinds that apps handle durably are journaled until somebody confirms them, and Iris
  // Chat syncs mutes, pins and contacts with 10449 to 10463.
  expect(DEFAULT_DURABLE_SESSION_KINDS as readonly number[]).not.toContain(DEVICE_SYNC_KIND);
  expect(DEVICE_SYNC_KIND < 10440 || DEVICE_SYNC_KIND > 10463).toBe(true);
});
