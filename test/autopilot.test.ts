import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { addDefaultPermissions, ciFixFor, disablePersistCredentials, pinActions } from "../src/ci/fixers.js";
import { actionableItems, applyPlan, budgetStop, workFor } from "../src/commands/autopilot.js";
import type { LedgerEntry } from "../src/config/schema.js";
import { ProjectState } from "../src/config/state.js";
import type { Plan, PlanItem, RefTarget } from "../src/plan/plan.js";

const dirs: string[] = [];
afterAll(() => dirs.forEach((d) => rmSync(d, { recursive: true, force: true })));

const WORKFLOW = `name: ci
on: [push]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4 # node
        with:
          node-version: 22
      - name: lint
        uses: "tj-actions/changed-files@v45"
      - uses: ./local-action
      - uses: docker/login-action@0123456789abcdef0123456789abcdef01234567 # v3
`;
const SHA = "a".repeat(40);

describe("CI fixers", () => {
  it("maps rule ids to fixers", () => {
    expect(ciFixFor("ci.gha.unpinned-action")).toBe("pin-actions");
    expect(ciFixFor("zizmor/unpinned-uses")).toBe("pin-actions");
    expect(ciFixFor("ci.gha.default-permissions")).toBe("default-permissions");
    expect(ciFixFor("zizmor/excessive-permissions")).toBe("default-permissions");
    expect(ciFixFor("zizmor/artipacked")).toBe("persist-credentials");
    expect(ciFixFor("ci.gha.script-injection")).toBeNull();
  });

  it("pins tags to SHAs and keeps the tag as a comment", async () => {
    const r = await pinActions(WORKFLOW, async (repo) => (repo === "tj-actions/changed-files" ? null : SHA));
    expect(r.text).toContain(`- uses: actions/checkout@${SHA} # v4`);
    expect(r.text).toContain(`- uses: actions/setup-node@${SHA} # v4`);
    expect(r.text).toContain('uses: "tj-actions/changed-files@v45"');
    expect(r.text).toContain("- uses: ./local-action");
    expect(r.text).toContain("docker/login-action@0123456789abcdef0123456789abcdef01234567 # v3");
    expect(r.unresolved).toEqual(["tj-actions/changed-files@v45"]);
  });

  it("adds a least-privilege permissions block once", () => {
    const r = addDefaultPermissions(WORKFLOW);
    expect(r.changed).toBe(true);
    expect(r.text).toMatch(/permissions:\n {2}contents: read\n\njobs:/);
    expect(addDefaultPermissions(r.text).changed).toBe(false);
  });

  it("sets persist-credentials: false, with or without a with: block", () => {
    const wf = `jobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/checkout@v4\n        with:\n          fetch-depth: 0\n      - run: echo hi\n`;
    const r = disablePersistCredentials(wf);
    expect(r.changed).toBe(2);
    expect(r.text).toBe(
      `jobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          persist-credentials: false\n      - uses: actions/checkout@v4\n        with:\n          persist-credentials: false\n          fetch-depth: 0\n      - run: echo hi\n`,
    );
    expect(disablePersistCredentials(r.text).changed).toBe(0);
    expect(disablePersistCredentials(`${wf}      - run: git push\n`).skipped).toMatch(/pushes/);
  });
});

describe("autopilot planning helpers", () => {
  it("stops on the cost or time budget", () => {
    expect(budgetStop({ budget: 5 }, 0, 4.99)).toBeNull();
    expect(budgetStop({ budget: 5 }, 0, 5.2)).toMatch(/cost budget/);
    expect(budgetStop({ maxMinutes: 10 }, 0, undefined, 11 * 60_000)).toMatch(/time budget/);
    expect(budgetStop({}, 0, 100)).toBeNull();
  });

  const item = (id: string, priority: PlanItem["priority"], refs: string[], kind: PlanItem["kind"] = "code-fix"): PlanItem => ({
    id,
    title: id,
    priority,
    kind,
    severity: "high",
    refs,
    threats: [],
    why: "",
    approach: "",
    effort: "S",
    risk: "",
    manualSteps: [],
    commands: [],
  });

  it("orders items now, next, later and filters by priority", () => {
    const plan = { items: [item("P1", "later", []), item("P2", "now", []), item("P3", "next", []), item("P4", "now", [])] } as unknown as Plan;
    expect(actionableItems(plan).map((i) => i.id)).toEqual(["P2", "P4", "P3", "P1"]);
    expect(actionableItems(plan, ["now"]).map((i) => i.id)).toEqual(["P2", "P4"]);
  });

  it("splits references into code, CI, dependency and manual work", () => {
    const f = (fp: string, file: string, ruleId: string, extra: Partial<LedgerEntry> = {}) => ({ fingerprint: fp, file, ruleId, severity: "high" }) as LedgerEntry & typeof extra;
    const refs: RefTarget[] = [
      { ref: "F1", kind: "finding", severity: "high", label: "sqli", finding: f("a", "src/db.ts", "sqli") },
      { ref: "F2", kind: "finding", severity: "medium", label: "pin", finding: f("b", ".github/workflows/ci.yml", "ci.gha.unpinned-action") },
      { ref: "F3", kind: "finding", severity: "high", label: "inj", finding: f("c", ".github/workflows/ci.yml", "ci.gha.script-injection") },
      { ref: "D1", kind: "dependency", severity: "high", label: "lodash", dep: { final: "allow" } as never },
      { ref: "D2", kind: "dependency", severity: "high", label: "evil", dep: { final: "block" } as never },
    ];
    const w = workFor(item("P1", "now", ["F1", "F2", "F3", "D1", "D2"]), refs);
    expect(w.code.map((x) => x.fingerprint)).toEqual(["a"]);
    expect(w.ci.map((x) => x.fingerprint)).toEqual(["b"]);
    expect(w.deps).toHaveLength(1);
    expect(w.manual).toEqual(["inj", "evil"]);
  });

  it("applies a CI item end to end on its own branch", async () => {
    const root = mkdtempSync(path.join(os.tmpdir(), "levi-apply-"));
    dirs.push(root);
    const git = (...a: string[]) => execFileSync("git", a, { cwd: root, encoding: "utf8" });
    git("init", "-q", "-b", "main");
    git("config", "user.email", "t@example.com");
    git("config", "user.name", "t");
    mkdirSync(path.join(root, ".github", "workflows"), { recursive: true });
    writeFileSync(path.join(root, ".github", "workflows", "ci.yml"), WORKFLOW);
    git("add", "-A");
    git("commit", "-qm", "init");
    const state = new ProjectState(root);
    state.ensure();
    writeFileSync(path.join(root, ".levi", "config.yaml"), "version: 1\n");

    const wfFinding = (fp: string, ruleId: string) => ({ fingerprint: fp, file: ".github/workflows/ci.yml", ruleId, severity: "medium", tool: "levi-ci" }) as LedgerEntry;
    const plan = {
      createdAt: new Date().toISOString(),
      backend: "test",
      project: "demo",
      summary: "",
      items: [item("P1", "now", ["F1", "F2"], "ci-hardening"), item("P2", "later", ["X"], "design")],
      notInPlan: [],
      openQuestions: [],
      droppedRefs: [],
      context: {
        refs: [
          { ref: "F1", kind: "finding", severity: "medium", label: "pin", finding: wfFinding("p", "ci.gha.unpinned-action") },
          { ref: "F2", kind: "finding", severity: "medium", label: "perm", finding: wfFinding("q", "ci.gha.default-permissions") },
          { ref: "X", kind: "ci-gap", severity: "low", label: "add IaC scanning" },
        ],
        stats: {},
      },
    } as unknown as Plan;
    const planFile = path.join(root, ".levi", "plan.json");
    writeFileSync(planFile, JSON.stringify(plan));

    const code = await applyPlan(root, plan, planFile, { yes: true, rescan: false, context: false, resolver: async () => SHA });
    expect(code).toBe(0);
    const branch = git("branch", "--list", "levi/secure-*")
      .trim()
      .replace(/^[*+ ]+/, "");
    const wf = git("show", `${branch}:.github/workflows/ci.yml`);
    expect(wf).toContain(`actions/checkout@${SHA} # v4`);
    expect(wf).toContain("permissions:\n  contents: read");
    expect(readFileSync(path.join(root, ".github", "workflows", "ci.yml"), "utf8")).toBe(WORKFLOW); // checkout untouched
    const report = readFileSync(path.join(root, ".levi", "private", "reports", `${branch.replace("levi/", "")}.md`), "utf8");
    expect(report).toMatch(/\| P1 P1 \| done \| 1 \|/);
    expect(report).toMatch(/\| P2 P2 \| by-hand \| 0 \|/);
  });
});
