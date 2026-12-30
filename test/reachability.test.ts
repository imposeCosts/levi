import { symlinkSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ledgerReport } from "../src/report/markdown.js";
import { checkReachability, realPlace, workOrder } from "../src/triage/reachability.js";
import { agents } from "./agents.js";
import { capture, finding, isolate, levi, repo, saveFindings, stubFetch, tmp, write } from "./support.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig()));
isolate();

const vuln = (o: object = {}) =>
  finding({
    fingerprint: "osv:1",
    tool: "osv-scanner",
    ruleId: "GHSA-2222-3333-4444",
    category: "vulnerable-dependency",
    title: "lodash@4.17.20: injection",
    file: "package-lock.json",
    packageName: "lodash",
    packageVersion: "4.17.20",
    ...o,
  });
const says = (reachable: string, path: string[] = []) => JSON.stringify({ results: [{ id: "GHSA-2222-3333-4444", reachable, path, why: "because" }] });
let root: string;
beforeEach(() => {
  vi.restoreAllMocks();
  capture();
  stubFetch([]);
  root = repo({ "src/a.js": 'const _ = require("lodash");\n_.template(x);\n', ".gitignore": ".env\n" });
  write(root, { ".env": "K=1\n" });
});
const ask = async (reply: string, f = vuln()) => {
  const st = levi(root);
  saveFindings(st, [f]);
  const a = agents({ "claude-code": () => reply });
  await checkReachability(root, st, {});
  return { f: st.ledger().findings[0]!, calls: a["claude-code"].calls };
};

describe("reachability", () => {
  it("records the path, and changes neither severity nor status", async () => {
    const { f } = await ask(says("yes", ["src/a.js:2", "src/made-up.js:1", ".env:1", "../x:1", "src/a.js:99"]));
    expect(f).toMatchObject({ severity: "high", status: "open", reachability: { verdict: "reachable", path: ["src/a.js:2"], version: "4.17.20" } });
    expect(ledgerReport({ version: 1, updatedAt: "", findings: [f] }, "t")).toContain("your code reaches it: src/a.js:2");
    expect((await ask(says("no"))).f).toMatchObject({ severity: "high", status: "open", reachability: { verdict: "not-found" } });
  });

  it("a yes without a place that exists is not known", async () => {
    expect((await ask(says("yes", ["src/made-up.js:1"]))).f.reachability?.verdict).toBe("unknown");
    expect((await ask("no idea")).f.reachability).toBeUndefined();
  });

  it("asks once per version, and not where a call graph has answered, for minor ones or when switched off", async () => {
    const done = { verdict: "not-found" as const, path: [], why: "", version: "4.17.20", at: "2026-01-01" };
    expect((await ask(says("no"), vuln({ reachability: done }))).calls).toHaveLength(0);
    expect((await ask(says("no"), vuln({ reachability: { ...done, version: "4.17.19" } }))).calls).toHaveLength(1);
    expect((await ask(says("no"), vuln({ usage: { status: "not-called" } }))).calls).toHaveLength(0);
    expect((await ask(says("no"), vuln({ severity: "medium" }))).calls).toHaveLength(0);
    const st = levi(root, { triage: { reachability: false } });
    saveFindings(st, [vuln()]);
    const a = agents({ "claude-code": () => says("no") });
    await checkReachability(root, st, {});
    expect(a["claude-code"].calls).toHaveLength(0);
  });

  it("orders within a severity only", () => {
    const r = (severity: "high" | "critical", verdict?: "reachable" | "not-found") => ({ severity, ...(verdict ? { reachability: { verdict, path: [], why: "", version: "", at: "" } } : {}) });
    const list = [r("high", "not-found"), r("high"), r("high", "reachable"), r("critical", "not-found")];
    expect([...list].sort(workOrder)).toEqual([list[3], list[2], list[1], list[0]]);
  });

  it("does not follow a link out of the project", () => {
    const out = tmp();
    write(out, { "x.js": "1\n" });
    symlinkSync(out, path.join(root, "link"));
    expect(realPlace(root, "link/x.js:1")).toBeNull();
    expect(realPlace(root, "src/a.js:1-2")).toBe("src/a.js:1");
  });
});
