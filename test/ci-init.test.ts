import { existsSync, mkdirSync, readFileSync, symlinkSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import YAML from "yaml";
import { ciInit } from "../src/commands/ci-init.js";
import { analyzeCi } from "../src/detect/cicd.js";
import { capture, isolate, repo, tmp, write } from "./support.js";

isolate();
const SHA = "a".repeat(40);
const resolver = async () => SHA;
const FILE = ".github/workflows/levi.yml";
const DAILY = ".github/workflows/levi-daily.yml";
const WEEKLY = ".github/workflows/levi-weekly.yml";
let root: string;
let io: ReturnType<typeof capture>;
const read = (f: string) => readFileSync(path.join(root, f), "utf8");
const go = (o: object = {}) => ciInit(root, { source: "o/levi@v1", yes: true, resolver, ...o });

beforeEach(() => {
  vi.restoreAllMocks();
  io = capture();
  root = repo();
});

describe("levi ci init", () => {
  it("writes a pull request check without secrets or rights", async () => {
    expect(await go()).toBe(0);
    const text = read(FILE);
    const w = YAML.parse(text);
    expect(w.on).toEqual({ pull_request: null });
    expect(w.permissions).toEqual({ contents: "read" });
    expect(Object.keys(w.jobs)).toEqual(["pull-request"]);
    expect(w.jobs["pull-request"].permissions).toBeUndefined();
    expect(text).not.toMatch(/secrets\.|pull_request_target|: write/);
    // Nothing from the event goes into a script, only into variables.
    for (const j of Object.values<{ steps: Array<{ run?: string }> }>(w.jobs)) for (const s of j.steps) expect(s.run ?? "").not.toContain("${{");
    for (const f of [WEEKLY, DAILY]) expect(existsSync(path.join(root, f))).toBe(false);
    expect(text).not.toContain("harden-runner");
  });

  it("passes levi's own workflow checks, with every option", async () => {
    await go({ codeScanning: true, weekly: true, daily: true, hardenRunner: true, maxMinutes: 20 });
    const daily = YAML.parse(read(DAILY));
    expect(daily.on).toEqual({ schedule: [{ cron: "41 5 * * *" }], workflow_dispatch: null });
    expect(read(DAILY)).not.toMatch(/secrets\.|: write|setup --yes/);
    for (const f of [FILE, WEEKLY, DAILY])
      for (const j of Object.values<{ steps: Array<{ uses?: string; with?: object }> }>(YAML.parse(read(f)).jobs))
        expect(j.steps[0]).toEqual({ uses: `step-security/harden-runner@${SHA}`, with: { "egress-policy": "audit" } });
    expect(analyzeCi(root).findings.filter((f) => f.file?.startsWith(".github/"))).toEqual([]);
    for (const f of [FILE, WEEKLY, DAILY]) for (const m of read(f).matchAll(/uses: (\S+)/g)) expect(m[1]).toMatch(/@a{40}$/);
    const w = YAML.parse(read(FILE));
    expect(w.jobs["security-tab"].permissions).toEqual({ contents: "read", "security-events": "write" });
    expect(read(WEEKLY)).toContain("--max-minutes 20\n");
    expect(YAML.parse(read(WEEKLY)).on).not.toHaveProperty("pull_request");
    expect(io.err()).toContain("need .levi/ in the repository");
  });

  it("does not replace your file, or write through a link, or without an answer", async () => {
    write(root, { [FILE]: "mine\n" });
    await expect(go()).rejects.toThrow("--force replaces it");
    expect(read(FILE)).toBe("mine\n");
    expect(await go({ force: true })).toBe(0);
    expect(await go()).toBe(0);
    expect(io.err()).toContain("up to date");
    root = repo();
    await expect(go({ yes: false })).rejects.toThrow("add --yes");
    expect(existsSync(path.join(root, FILE))).toBe(false);
    const out = tmp();
    mkdirSync(path.join(root, ".github"));
    symlinkSync(out, path.join(root, ".github/workflows"));
    await expect(go()).rejects.toThrow("symlink");
  });

  it("refuses a source it cannot pin", async () => {
    await expect(go({ source: undefined })).rejects.toThrow("--source");
    for (const source of ["levi", "o/levi; rm -rf /", "o/levi@v1@v2", "-o/x"]) await expect(go({ source })).rejects.toThrow("is not owner/name");
    await expect(go({ resolver: async () => null })).rejects.toThrow("cannot find o/levi@v1");
    await expect(go({ resolver: async (r: string) => (r === "o/levi" ? SHA : null) })).rejects.toThrow("nothing was written");
    await expect(go({ weekly: true, maxMinutes: NaN })).rejects.toThrow("--max-minutes");
    expect(existsSync(path.join(root, FILE))).toBe(false);
  });
});
