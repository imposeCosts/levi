import { chmodSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { parseStatus } from "../src/scanners/gh-secure.js";

// The formats that v0.1.0 (Bash) and v2.0.0-rc.2 (Go) print when output is not a terminal.
const BASH = `
=== Security Feature Status for o/r ===
  ✗ Branch Protection — not enabled
  ℹ 1 active ruleset(s) found: main
  ✗ Private Vulnerability Reporting — not enabled
  ✓ Secret Scanning Push Protection
  ✗ Dependabot Alerts — not enabled
  ✓ Dependabot Security Updates
  ✗ Code Scanning (CodeQL) — not enabled

  2/6 features enabled
`;
const GO = `Security status for github.com/o/r
Default branch: "main"
Visibility: public

Check                            State
Legacy branch protection         disabled
Private vulnerability reporting  disabled
Secret scanning push protection  enabled
Dependabot alerts                unknown
Dependabot security updates      enabled
CodeQL default setup             enabled
Immutable releases               disabled
  Active rulesets: 0; not proof of default-branch protection
  Dependabot alerts: HTTP 403

Summary (7 checks): 3 enabled, 3 disabled, 1 unknown, 0 unsupported

Workflow provenance attestation adoption (default branch at abc)
  missing .github/workflows/release.yml job publish [Docker]: no provenance
  review .github/workflows/x.yml job y [reusable workflow]: cannot judge
`;

describe("gh-secure", () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "levi-ghs-"));
  const bin = path.join(tmp, "bin");
  const root = path.join(tmp, "root");
  const log = path.join(tmp, "log");
  mkdirSync(bin);
  mkdirSync(root);

  beforeEach(() => writeFileSync(log, ""));

  async function scan(o: { status: string; repo?: object; from?: string }) {
    const view = { nameWithOwner: "o/r", url: "https://github.com/o/r", visibility: "PUBLIC", viewerPermission: "ADMIN", ...o.repo };
    writeFileSync(
      path.join(bin, "gh"),
      `#!${process.execPath}
const a = process.argv.slice(2).join(" ");
require("fs").appendFileSync(${JSON.stringify(log)}, a + "\\n");
if (a === "extension list") console.log("gh secure\\t${o.from ?? "GitHubSecurityLab/gh-secure"}\\tv1");
else if (a.startsWith("repo view")) console.log(${JSON.stringify(JSON.stringify(view))});
else { console.log(${JSON.stringify(o.status)}); process.exitCode = 1; }
`,
    );
    chmodSync(path.join(bin, "gh"), 0o755);
    const before = process.env.PATH;
    process.env.PATH = `${bin}${path.delimiter}${before}`;
    try {
      vi.resetModules();
      return await (await import("../src/scanners/gh-secure.js")).runGhSecure(root);
    } finally {
      process.env.PATH = before;
    }
  }
  const ids = (r: { findings: Array<{ ruleId: string; severity: string }> }) => r.findings.map((f) => `${f.ruleId} ${f.severity}`);

  it("reads both output formats", () => {
    expect(parseStatus(BASH)).toMatchObject({ reliable: false, rulesets: 1 });
    expect(parseStatus(BASH).states.size).toBe(6);
    expect(parseStatus(GO).states.size).toBe(7);
  });

  it("reports what is off, never what could not be read, and only ever asks for the status", async () => {
    const r = await scan({ status: GO });
    expect(ids(r)).toEqual(["github.branch-protection medium", "github.private-reporting low", "github.immutable-releases low", "github.provenance low"]);
    expect(r.note).toContain("dependabot-alerts");
    // An earlier finding about a setting that could not be read stays open.
    expect(r.tools).not.toContain("gh-secure/dependabot-alerts");
    expect(
      readFileSync(log, "utf8")
        .trim()
        .split("\n")
        .filter((l) => l.includes("secure")),
    ).toEqual(["extension exec secure status --repo o/r"]);
  });

  it("allows for rulesets, private repositories and code scanning in the pipeline", async () => {
    mkdirSync(path.join(root, ".github/workflows"), { recursive: true });
    writeFileSync(path.join(root, ".github/workflows/scan.yml"), "jobs:\n  a:\n    steps:\n      - uses: github/codeql-action/analyze@v4\n");
    expect(ids(await scan({ status: BASH, repo: { visibility: "PRIVATE" } }))).toEqual(["github.branch-protection info", "github.dependabot-alerts medium"]);
  });

  it("skips when the answer would not mean anything", async () => {
    expect(await scan({ status: BASH, repo: { viewerPermission: "WRITE" } })).toMatchObject({ findings: [], tools: [], note: expect.stringContaining("admin") });
    expect(await scan({ status: GO, repo: { url: "https://ghe.example.com/o/r" } })).toMatchObject({ findings: [], tools: [] });
    expect(await scan({ status: GO, from: "someone/gh-secure" })).toMatchObject({ findings: [], note: expect.stringContaining("not installed") });
  });
});
