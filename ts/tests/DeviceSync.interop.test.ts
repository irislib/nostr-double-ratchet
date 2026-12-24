/**
 * The TypeScript and Rust device sync talk to each other for real, each asking and answering.
 * DEVICE_SYNC_PEER names the built `device-sync-stdio` example of the Rust crate.
 */
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { describe, expect, it } from "vitest";
import { Device, note, range } from "./DeviceSync.support";

const peer = process.env.DEVICE_SYNC_PEER;
if (!peer && process.env.REQUIRE_INTEROP_VECTORS === "true") throw new Error("Build device-sync-stdio and set DEVICE_SYNC_PEER.");

function rust(...args: number[]) {
  const child = spawn(peer!, args.map(String), { stdio: ["pipe", "pipe", "inherit"] });
  const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
  return {
    async ask(command: string): Promise<unknown[]> {
      child.stdin.write(`${command}\n`);
      const { value, done } = await lines.next();
      if (done) throw new Error("The Rust device stopped.");
      return JSON.parse(value);
    },
    stop: () => child.kill(),
  };
}

/** TypeScript is device `b`, Rust is device `a`. */
async function run(b: Device, a: ReturnType<typeof rust>, first: unknown[] = []) {
  const toB = [...first];
  for (let count = 0; ; count++) {
    if (count > 20_000) throw new Error("The devices never stop talking.");
    const [text] = b.outbox.splice(0, 1);
    if (text) toB.push(...await a.ask(`packet ${b.now} ${text}`));
    else if (toB.length) await b.receive("a", JSON.stringify(toB.shift()));
    else return;
  }
}

describe.skipIf(!peer)("device sync with the Rust crate", () => {
  for (const starter of ["TypeScript", "Rust"]) {
    it(`fills both sides when ${starter} says hello`, async () => {
      const a = rust(0, 700), b = new Device("a", range(650, 900));
      b.now = 1000;
      const [id, value] = note(901, "Ä \"quoted\" \\ 𝄞 \u2028 \u0007 line\nbreak");
      b.notes.set(id, value);
      try {
        if (starter === "Rust") await run(b, a, await a.ask("hello 1000"));
        else {
          await b.sync.hello("a");
          await run(b, a);
        }
        const ids = [...b.notes.keys()].sort();
        expect(ids).toHaveLength(901);
        expect(await a.ask("notes")).toEqual(ids);
        expect(b.sync.outcome("a", "notes")).toMatchObject({ complete: true, received: 650 });
      } finally {
        a.stop();
      }
    });
  }

  it("gets earlier records from Rust only after a yes there", async () => {
    const a = rust(0, 100, 90), b = new Device("a", []);
    b.now = 1000;
    try {
      await b.sync.hello("a");
      await run(b, a);
      expect(b.times).toEqual(range(90, 100));
      await a.ask("answer");
      await run(b, a, await a.ask("hello 1000"));
      expect(b.times).toEqual(range(0, 100));
    } finally {
      a.stop();
    }
  });
});
