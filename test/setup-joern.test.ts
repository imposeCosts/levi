import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, readlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import { crc32 } from "node:zlib";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setup } from "../src/commands/setup.js";
import { userConfigFile } from "../src/config/user.js";
import { binDir, currentPlatform, toolsHome } from "../src/setup/tools.js";
import { capture, isolate, programs, stubFetch, tmp } from "./support.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig()));
isolate();

/** A zip without compression. A mode of 0o120777 makes the entry a link. */
function zip(files: Record<string, { text: string; mode?: number }>): Buffer {
  const local: Buffer[] = [];
  const central: Buffer[] = [];
  let at = 0;
  for (const [name, { text, mode = 0o100644 }] of Object.entries(files)) {
    const data = Buffer.from(text);
    const n = Buffer.from(name);
    const common = Buffer.alloc(26);
    common.writeUInt16LE(20, 0);
    common.writeUInt32LE(crc32(data), 10);
    common.writeUInt32LE(data.length, 14);
    common.writeUInt32LE(data.length, 18);
    common.writeUInt16LE(n.length, 22);
    const entry = Buffer.concat([Buffer.from("PK\x03\x04"), common, n, data]);
    const tail = Buffer.alloc(14);
    tail.writeUInt32LE((mode << 16) >>> 0, 6);
    tail.writeUInt32LE(at, 10);
    central.push(Buffer.concat([Buffer.from("PK\x01\x02"), Buffer.from([20, 3]), common, tail, n]));
    local.push(entry);
    at += entry.length;
  }
  const dir = Buffer.concat(central);
  const end = Buffer.alloc(18);
  end.writeUInt16LE(central.length, 4);
  end.writeUInt16LE(central.length, 6);
  end.writeUInt32LE(dir.length, 8);
  end.writeUInt32LE(at, 12);
  return Buffer.concat([...local, dir, Buffer.from("PK\x05\x06"), end]);
}

const GOOD = { "joern-cli/joern": { text: "#!/bin/sh\n", mode: 0o100755 }, "joern-cli/joern-parse": { text: "#!/bin/sh\n" }, "joern-cli/lib/a.jar": { text: "x", mode: 0o644 } }; // no file type, as in Joern's own archives
const home = () => path.join(toolsHome(), "joern");
let io: ReturnType<typeof capture>;
let fetched: string[];

function serve(body: Buffer, o: { size?: number; digest?: string | null; tag?: string } = {}): void {
  const name = `joern-cli-linux-${currentPlatform().arch === "x64" ? "x86_64" : "arm64"}.zip`;
  const digest = o.digest === undefined ? `sha256:${createHash("sha256").update(body).digest("hex")}` : o.digest;
  stubFetch([
    [
      /api\.github\.com/,
      [
        {
          tag_name: o.tag ?? "v4.0.1",
          draft: false,
          prerelease: false,
          published_at: "2020-01-01T00:00:00Z",
          assets: [{ name, browser_download_url: `https://dl.example/${name}`, size: o.size ?? body.length, digest }],
        },
      ],
    ],
    [/dl\.example/, () => (fetched.push(name), new Response(new Uint8Array(body)))],
  ]);
}
const run = (o: object = {}) => setup(tmp(), { tools: ["joern"], yes: true, ...o });

beforeEach(() => {
  vi.restoreAllMocks();
  io = capture();
  fetched = [];
  programs.clear();
  programs.set("java", () => ({ stderr: 'openjdk version "21.0.4" 2024-07-16' }));
  programs.set("unzip", (args) => {
    const r = spawnSync("unzip", args, { encoding: "utf8" });
    return { exitCode: r.status ?? -1, stdout: r.stdout, stderr: r.stderr };
  });
});

const ready = process.platform === "linux" && spawnSync("unzip", ["-v"]).status === 0;
describe.runIf(ready)("levi setup joern", () => {
  it("installs both programs, switches Joern on and removes its older version", async () => {
    mkdirSync(path.join(home(), "v3.9.0"), { recursive: true });
    serve(zip(GOOD));
    expect(await run()).toBe(0);
    for (const b of ["joern", "joern-parse"]) expect(readlinkSync(path.join(binDir(), b))).toBe(path.join(home(), "v4.0.1/joern-cli", b));
    expect(execFileSync("stat", ["-c", "%a", path.join(home(), "v4.0.1/joern-cli/joern-parse")], { encoding: "utf8" }).trim()).toBe("755");
    expect(readdirSync(home())).toEqual(["v4.0.1"]);
    expect(readFileSync(userConfigFile(), "utf8")).toMatch(/codeIndex:\s+joern: true/);
  });

  it("leaves a choice in your settings alone", async () => {
    writeFileSync(userConfigFile(), "codeIndex:\n  joern: false # not on this laptop\n");
    serve(zip(GOOD), { tag: "v4.0.2" });
    expect(await run()).toBe(0);
    expect(readFileSync(userConfigFile(), "utf8")).toContain("joern: false # not on this laptop");
  });

  it("is not part of a plain setup, and a dry run changes nothing", async () => {
    serve(zip(GOOD));
    await run({ tools: [], dryRun: true });
    expect(io.err()).not.toContain("joern");
    expect(await run({ dryRun: true })).toBe(0);
    expect(fetched).toEqual([]);
  });

  it.each([
    ["old Java", () => programs.set("java", () => ({ stderr: 'openjdk version "17.0.1"' })), {}, "Java 21 or newer (found 17)"],
    ["no Java", () => programs.delete("java"), {}, "found none"],
    ["no unzip", () => programs.delete("unzip"), {}, "needs unzip"],
    ["an absurd size", () => {}, { size: 1e15 }, "larger than"],
  ])("does not download with %s", async (_n, prepare, o, message) => {
    prepare();
    serve(zip(GOOD), o);
    expect(await run()).toBe(1);
    expect(io.err()).toContain(message);
    expect(fetched).toEqual([]);
  });

  it("refuses links, paths that lead out, a wrong or missing checksum and more data than announced", async () => {
    const tag = "v5.0.0";
    const cases: Array<[Buffer, object, string]> = [
      [zip({ ...GOOD, "joern-cli/out": { text: "/etc", mode: 0o120777 } }), {}, "links or devices"],
      [zip({ ...GOOD, "../../evil": { text: "x" } }), {}, "leads out of it"],
      [zip({ "joern-cli/joern": { text: "x" } }), {}, "has no joern-parse"],
      [Buffer.from("not a zip"), {}, "not a readable archive"],
      [zip(GOOD), { digest: `sha256:${"0".repeat(64)}` }, "SHA-256 mismatch"],
      [zip(GOOD), { digest: null }, "gives no digest"],
      [Buffer.concat([zip(GOOD), Buffer.alloc(5000)]), { size: 10 }, "download exceeded"],
    ];
    for (const [body, o, message] of cases) {
      serve(body, { ...o, tag });
      expect(await run({ force: true }), message).toBe(1);
      expect(io.err()).toContain(message);
      expect(existsSync(path.join(home(), tag)), message).toBe(false);
    }
    expect(readdirSync(home()).filter((d) => d.startsWith("new-"))).toEqual([]);
  });
});
