import { mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { doctor } from "../src/commands/doctor.js";
import { setup } from "../src/commands/setup.js";
import { DepPolicy } from "../src/config/schema.js";
import { collectDeepEvidence, type Evidence } from "../src/deps/evidence.js";
import { evaluate } from "../src/deps/gate.js";
import { scanContents, yaraSignal } from "../src/deps/yara.js";
import { toolsHome, yaraRules } from "../src/setup/tools.js";
import { sha, zip } from "./registry-world.js";
import { capture, isolate, programs, ran, stubFetch, tmp } from "./support.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig()));
let io: ReturnType<typeof capture>;

const files = new Map([
  ["lib/a.node", Buffer.from("\0evil")],
  ["../../index.js", Buffer.from("ok")],
]);
const haveRules = (v = "20261220") => {
  mkdirSync(path.join(toolsHome(), "yara-rules", v), { recursive: true });
  writeFileSync(path.join(toolsHome(), "yara-rules", v, "yara-rules-core.yar"), "rule x {}");
};
/** Like `yr`: finds levi's mark, and "evil" in a file. */
const yr = (args: string[]) => {
  if (args[0] === "--version") return "yara-x-cli 1.25.0";
  const dir = args.at(-1)!;
  const mark = /"(\w+)"/.exec(readFileSync(args.at(-2)!, "utf8"))![1]!;
  const lines = readdirSync(dir).flatMap((f) => {
    const b = readFileSync(path.join(dir, f), "utf8");
    const rules = [...(b.includes("evil") ? ["Evil_Rule"] : []), ...(b.includes(mark) ? ["levi_mark"] : [])];
    return rules.length ? [JSON.stringify({ path: path.join(dir, f), rules: rules.map((identifier) => ({ identifier })) })] : [];
  });
  return lines.join("\n");
};
beforeEach(() => {
  isolate();
  io = capture();
  programs.clear();
  ran.length = 0;
  haveRules();
  programs.set("yr", yr);
});

describe("YARA on package files", () => {
  it("names the file and the rule, and writes no name from the archive", async () => {
    const r = await scanContents(files);
    expect(r).toEqual({ ok: true, files: 2, compiled: 1, hits: [{ file: "lib/a.node", rule: "Evil_Rule" }] });
    expect(yaraSignal(r)).toBe("YARA: looks like known malware: lib/a.node (Evil_Rule)");
  });

  it("does not take a scan that did not happen for a clean one", async () => {
    programs.set("yr", () => "");
    expect(await scanContents(files)).toEqual({ ok: false, error: "it did not scan the files" });
    programs.set("yr", (a) => ({ stdout: yr(a), stderr: "error: can't open `0`" }));
    expect(await scanContents(files)).toEqual({ ok: false, error: "error: can't open `0`" });
    programs.set("yr", () => ({ exitCode: 1, stderr: "" }));
    expect(await scanContents(files)).toEqual({ ok: false, error: "exit 1" });
    programs.set("yr", () => ({ exitCode: -1, timedOut: true }));
    expect(await scanContents(files)).toMatchObject({ error: "it took more than 3 minutes" });
    programs.delete("yr");
    expect(await scanContents(files)).toEqual({ ok: false, error: "not installed: levi setup yara-x" });
  });

  it("runs only when it is installed, unless the policy says on", async () => {
    stubFetch([[/./, 404]]);
    const p = (name: string) => ({ ecosystem: "cargo" as const, name, version: "1.0.0" });
    const yara = async (name: string, policy: object) => (await collectDeepEvidence(p(name), DepPolicy.parse(policy))).yara;
    expect(await yara("a", {})).toMatchObject({ ok: false });
    expect(await yara("a", { yara: "off" })).toBeUndefined();
    expect(await yara("a", { trusted: ["cargo:a"] })).toBeUndefined();
    programs.delete("yr");
    expect(await yara("b", {})).toBeUndefined();
    expect(await yara("b", { yara: "on" })).toEqual({ ok: false, error: "not installed: levi setup yara-x" });
  });

  it("a match needs a person; a missing scan only when the policy says on", () => {
    const old = "2020-01-01T00:00:00Z";
    const gate = (yara: Evidence["yara"], policy: object = {}) =>
      evaluate(
        { ecosystem: "npm", name: "x", version: "1.0.0", from: "0.9.0", reason: "manual" },
        {
          package: { ecosystem: "npm", name: "x", version: "1.0.0" },
          collectedAt: old,
          osv: { ok: true, ids: [], malicious: [] },
          ghsa: { ok: true, malware: [] },
          socket: { ok: false, error: "no key" },
          depsDev: { ok: true, provenance: false },
          registry: { ok: true, publishedAt: old },
          yara,
        } as Evidence,
        DepPolicy.parse(policy),
      );
    const hit = { ok: true as const, files: 1, compiled: 1, hits: [{ file: "a.node", rule: "R" }] };
    expect(gate(hit)).toMatchObject({ verdict: "review", needsHuman: true });
    expect(gate({ ...hit, hits: [] })).toMatchObject({ verdict: "allow", notes: ["YARA: no known malware in 1 files, 1 of them not text"] });
    const no = { ok: false as const, error: "too big" };
    expect(gate(no)).toMatchObject({ verdict: "allow", notes: ["YARA did not scan it: too big"] });
    expect(gate(no, { yara: "on" })).toMatchObject({ verdict: "review", needsHuman: false });
  });
});

describe("levi setup yara-rules", () => {
  const serve = (body: Buffer, tag = "20261227") =>
    stubFetch([
      [
        /api\.github\.com/,
        [
          {
            tag_name: tag,
            draft: false,
            prerelease: false,
            published_at: "2020-01-01T00:00:00Z",
            assets: [{ name: "yara-forge-rules-core.zip", browser_download_url: "https://dl.example/r.zip", size: body.length, digest: `sha256:${sha(body)}` }],
          },
        ],
      ],
      [/r\.zip$/, () => new Response(new Uint8Array(body))],
    ]);
  const run = () => setup(tmp(), { tools: ["yara-rules"], yes: true });

  it("replaces older rules, and leaves current ones", async () => {
    serve(zip({ "packages/core/yara-rules-core.yar": "rule new {}" }));
    expect(await run()).toBe(0);
    expect(readdirSync(path.join(toolsHome(), "yara-rules"))).toEqual(["20261227"]);
    expect(readFileSync(yaraRules()!, "utf8")).toBe("rule new {}");
    expect(await run()).toBe(0);
    expect(io.err()).toContain("up to date (20261227)");
  });

  it("keeps the old rules when the download has none", async () => {
    serve(zip({ "other.txt": "x" }), "20261228");
    const before = yaraRules();
    expect(await run()).toBe(1);
    expect(io.err()).toContain("yara-rules-core.yar not found");
    expect(yaraRules()).toBe(before);
  });
});

it("doctor names the rules", async () => {
  await doctor(tmp(), { json: true });
  expect(JSON.parse(io.out()).checks.find((c: { name: string }) => c.name === "yara rules")).toMatchObject({ ok: true });
  expect(ran.some((r) => r.cmd === "yr")).toBe(true);
});
