import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { agentOutage, readLocation } from "../evals/lib/solve.ts";
import { interval, type PatchCase, pick, sample } from "../evals/patcheval/lib.ts";

const make = (n: number, language: string): PatchCase => ({
  cve_id: `CVE-2020-${1000 + n}`,
  cve_description: "x",
  cwe_info: {},
  repo: "https://github.com/a/b",
  programming_language: language,
  vul_func: [],
  image_url: `ghcr.io/patcheval-cve/patcheval-cve:cve-2020-${1000 + n}`,
});
const all = Array.from({ length: 30 }, (_, i) => make(i, ["Go", "JavaScript", "Python"][i % 3]!));

describe("patcheval cases", () => {
  it("samples the same cases whatever their order, with each language in turn", () => {
    const a = sample(all, 9);
    expect(sample([...all].reverse(), 9)).toEqual(a);
    for (const l of ["Go", "JavaScript", "Python"]) expect(a.filter((c) => c.programming_language === l)).toHaveLength(3);
    // A larger sample goes on from the smaller one, so a run can be extended.
    expect(sample(all, 12).slice(0, 9)).toEqual(a);
    expect(sample(all, 99)).toHaveLength(30);
  });

  it("picks by id or language and refuses what it does not know", () => {
    expect(pick(all, ["go"])).toHaveLength(10);
    expect(pick(all, ["cve-2020-1001"]).map((c) => c.cve_id)).toEqual(["CVE-2020-1001"]);
    expect(() => pick(all, ["CVE-1999-1"])).toThrow(/no such case/);
  });

  it("gives a wide interval for few cases", () => {
    const [lo, hi] = interval(7, 9);
    expect(lo).toBeCloseTo(45.3, 0);
    expect(hi).toBeCloseTo(93.7, 0);
    expect(interval(0, 0)).toEqual([0, 100]);
  });
});

describe("readLocation", () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(path.join(os.tmpdir(), "levi-loc-"));
    mkdirSync(path.join(dir, "src"));
    writeFileSync(path.join(dir, "src", "a.js"), "x\n");
    symlinkSync("/etc/hostname", path.join(dir, "link"));
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it("accepts a file of the checkout", () => {
    expect(readLocation({ file: "./src/a.js", line: "3", title: "t" }, dir)).toEqual({ file: "src/a.js", line: 3, title: "t" });
    expect(readLocation({ file: "src/a.js" }, dir)).toEqual({ file: "src/a.js", line: 1, title: "Reported vulnerability" });
  });

  it("refuses anything else", () => {
    for (const file of ["../x", "/etc/passwd", "src", "src/none.js", "link", "", undefined]) expect(readLocation({ file, line: 1 }, dir)).toBeNull();
    expect(readLocation("no object", dir)).toBeNull();
  });
});

describe("agentOutage", () => {
  it("sees a spent limit or a lost login, and nothing else", () => {
    expect(agentOutage("ok\n✗ hunt agent · read a.c failed: You've hit your 5-hour limit · resets 1am")).toMatch(/limit/);
    expect(agentOutage("✗ hunt agent failed: claude failed: not logged in: Authentication required")).toMatch(/logged in/);
    expect(agentOutage("critical a.js:1 login has no rate limit\n✓ committed")).toBeUndefined();
  });
});
