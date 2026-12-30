import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { type ApplyOptions, applyPlan, resumableRun } from "../src/commands/autopilot.js";
import { addDefaultPermissions, disablePersistCredentials, gitHubResolver, pinActions } from "../src/ci/fixers.js";
import type { ProjectState } from "../src/config/state.js";
import type { Plan, PlanItem, RefTarget } from "../src/plan/plan.js";
import { agents } from "./agents.js";
import { registries } from "./registry-world.js";
import { answers, asked, capture, finding, ghWith, git, isolate, levi, programs, repo, sarif, saveFindings, setTty, write } from "./support.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig()));
vi.mock("@inquirer/prompts", async () => (await import("./support.js")).fakePrompts());
isolate();

const SHA = "b".repeat(40);
let root: string;
let state: ProjectState;
let io: ReturnType<typeof capture>;

const item = (id: string, refs: string[], o: Partial<PlanItem> = {}): PlanItem => ({
  id,
  title: id,
  priority: "now",
  kind: "code-fix",
  severity: "high",
  refs,
  threats: [],
  why: "",
  approach: "",
  effort: "S",
  risk: "",
  manualSteps: [],
  commands: [],
  ...o,
});
const ref = (r: string, o: Partial<RefTarget>): RefTarget => ({ ref: r, kind: "finding", severity: "high", label: `label ${r}`, ...o });
const plan = (items: PlanItem[], refs: RefTarget[]) =>
  ({ createdAt: "2026-01-01T00:00:00Z", backend: "t", project: "demo", summary: "", items, notInPlan: [], openQuestions: [], droppedRefs: [], context: { refs, stats: {} } }) as unknown as Plan;
const apply = (p: Plan, o: Partial<ApplyOptions> = {}, resume?: Parameters<typeof applyPlan>[4]) =>
  applyPlan(root, p, path.join(root, "plan.json"), { yes: true, rescan: false, context: false, ...o }, resume);
const branch = () => git(root, "branch", "--list", "levi/secure-*", "--format=%(refname:short)");
const log = () => git(root, "log", "--format=%s", `main..${branch()}`).split("\n");
const wf = (fp: string, ruleId: string, file = ".github/workflows/ci.yml") => finding({ fingerprint: fp, ruleId, file, tool: "levi-ci" });

const start = (files: Record<string, string> = {}, config: object = {}) => {
  root = repo({ "src/db.js": "bad\n", ".gitignore": ".levi/\n", ...files });
  state = levi(
    root,
    {
      scanners: { rules: ["builtin"], secrets: false, ci: false, agentTooling: false, appChecks: false, modelFiles: false, sca: false },
      fix: { review: false, regressionTests: { enabled: false } },
      ...config,
    } as never,
    { packageManagers: ["npm"] },
  );
  programs.set("opengrep", (_a, o) => sarif(readFileSync(path.join(o.cwd!, "src/db.js"), "utf8").includes("bad") ? [{ ruleId: "js.sqli" }] : []));
};

beforeEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  io = capture();
  programs.clear();
  answers.length = asked.length = 0;
  setTty(false);
  agents({});
  start();
});

describe("before anything is applied", () => {
  it("asks first", async () => {
    const p = plan([item("P1", ["F1"])], [ref("F1", {})]);
    expect(await apply(plan([], []))).toBe(0);
    expect(io.err()).toContain("nothing to apply");
    await expect(apply(p, { yes: false })).rejects.toThrow("Coding agents: run `levi next`");
    setTty(true);
    answers.push(false, false);
    expect(await apply(p, { yes: false })).toBe(0);
    expect(await apply(plan([item("P1", []), item("P2", [])], []), { yes: false, pr: true })).toBe(0);
    expect(asked[0]).toMatch(/^Apply 1 plan item on a new branch/);
    expect(asked[1]).toMatch(/2 plan items.*a draft PR is opened/);
    expect(branch()).toBe("");
  });

  it("stops at the budget, and resumes later", async () => {
    const p = plan([item("P1", ["F1"])], [ref("F1", { kind: "ci-gap" })]);
    expect(resumableRun(state)).toBeNull();
    expect(await apply(p, { maxMinutes: 0 })).toBe(1);
    expect(io.err()).toContain("stopping: time budget reached (0 min)");
    write(state.workDir, { "runs/z.json": "broken" });
    const run = resumableRun(state)!;
    expect(run.stopped).toContain("time budget");
    expect(await apply(p, {}, run)).toBe(1);
    expect(io.err()).toContain("resuming");
    expect(resumableRun(state)).toBeNull();
    await expect(apply(p, {}, { ...run, items: {}, worktree: { ...run.worktree, path: "/nonexistent" } })).rejects.toThrow("is gone");
  });
});

describe("what gets applied", () => {
  const code = finding();

  it("fixes code, rescans the branch and refreshes the context", async () => {
    saveFindings(state, [code]);
    agents({ "claude-code": (t) => (write(t.ctx.root, { "src/db.js": "good\n" }), "<status>fixed</status><rationale>ok</rationale>") });
    expect(await apply(plan([item("P1", ["F1"])], [ref("F1", { finding: code })]), { rescan: true, context: true })).toBe(0);
    expect(log()).toEqual(["fix(security): SQL injection"]);
    const report = readFileSync(path.join(state.reportsDir, `${branch().replace("levi/", "")}.md`), "utf8");
    expect(report).toMatch(/\| P1 P1 \| done \| 1 \| 1 fixed/);
    expect(report).toMatch(/\| high \| 1 \| 0 \|/);
    expect(io.err()).toContain("security context refreshed");
  });

  it("reports what failed, and goes on", async () => {
    const other = finding({ fingerprint: "x2", file: "src/other.js" });
    agents({ "claude-code": () => "<status>not_fixable</status>" });
    const p = plan(
      [item("P1", ["F1", "M1", "M2", "M3", "M4", "M5", "M6"]), item("P2", ["F2"])],
      [ref("F1", { finding: code }), ref("F2", { finding: other }), ...[1, 2, 3, 4, 5, 6].map((i) => ref(`M${i}`, { kind: "ci-gap" }))],
    );
    expect(await apply(p)).toBe(1);
    expect(io.err()).toMatch(/✗ P1 failed/);
    expect(io.err()).toContain("nothing was committed");
    const report = readFileSync(path.join(state.workDir, "runs", readdirSync(path.join(state.workDir, "runs"))[0]!), "utf8");
    expect(report).toContain("by hand: label M1; label M2; label M3; label M4; label M5 …");
  });

  it("survives an agent that is missing, a broken rescan and a broken context", async () => {
    write(root, { ".levi/SECURITY_CONTEXT.md/x": "" });
    expect(await apply(plan([item("P1", ["F1"])], [ref("F1", { finding: code })]), { context: true })).toBe(1);
    expect(io.err()).toContain("security context not refreshed");
    expect(readFileSync(path.join(state.workDir, "runs", readdirSync(path.join(state.workDir, "runs"))[0]!), "utf8")).toContain("error: no agent backend available");
  });

  it("goes on when a failed item cannot be cleaned up", async () => {
    const wt = await import("../src/git/worktree.js");
    vi.spyOn(wt, "discardChanges").mockRejectedValue(new Error("busy"));
    expect(await apply(plan([item("P1", ["F1"])], [ref("F1", { finding: code })]))).toBe(1);
    expect(io.err()).toMatch(/P1 failed\n.*error: no agent backend available/);
  });

  it("hardens workflows", async () => {
    const both = "on: push\npermissions: {}\njobs:\n  a:\n    steps:\n      - uses: a/b@v1\n      - uses: actions/checkout@v4\n";
    start({ ".github/workflows/ci.yml": both, ".github/workflows/push.yml": `${both}      - run: git push\n` });
    const p = plan(
      [item("P1", ["A", "B", "C", "D"]), item("P2", ["E"])],
      [
        ref("A", { finding: wf("a", "ci.gha.unpinned-action") }),
        ref("B", { finding: wf("b", "zizmor/artipacked") }),
        ref("C", { finding: wf("c", "zizmor/artipacked", ".github/workflows/push.yml") }),
        ref("D", { finding: wf("d", "ci.gha.unpinned-action", ".github/workflows/gone.yml") }),
        ref("E", { finding: wf("e", "excessive-permissions") }),
      ],
    );
    expect(await apply(p, { resolver: async (r) => (r === "a/b" ? null : SHA), pr: true })).toBe(0);
    expect(git(root, "show", `${branch()}:.github/workflows/ci.yml`)).toContain(`actions/checkout@${SHA} # v4\n        with:\n          persist-credentials: false`);
    expect(io.err()).toMatch(/· P2 skipped/);
    expect(io.err()).toContain("draft PR not opened");
    const run = JSON.stringify(JSON.parse(readFileSync(path.join(state.workDir, "runs", readdirSync(path.join(state.workDir, "runs"))[0]!), "utf8")).items.P1);
    expect(run).toContain("could not resolve a/b@v1");
    expect(run).toContain("persist-credentials left as is");
    expect(run).toContain("gone.yml: not found");
  });

  it("upgrades runtimes and updates dependencies", async () => {
    registries();
    const world = globalThis.fetch;
    const lock = (v: string) => JSON.stringify({ packages: { "node_modules/okdep": { version: v } } });
    start({ ".nvmrc": "16\n", "package.json": '{"dependencies":{"okdep":"1.0.0"}}', "package-lock.json": lock("1.0.0") });
    vi.stubGlobal("fetch", async (u: string, i?: RequestInit) => (/endoflife/.test(String(u)) ? Response.json([{ cycle: "22", eol: "2099-01-01" }]) : world(u, i)));
    agents({ "claude-code": () => '<status>not_fixable</status>{"verdict":"allow","reasons":["fine"]}' });
    let ok = true;
    programs.set("npm", (_a, o) => (ok ? (writeFileSync(path.join(o.cwd!, "package-lock.json"), lock("1.0.1")), "") : { exitCode: 1, stderr: "no" }));
    const dep = () =>
      ({
        candidate: { ecosystem: "npm", name: "okdep", version: "1.0.1", from: "1.0.0", reason: "vulnerable" },
        final: "allow",
        gate: { verdict: "allow", reasons: [], signals: [], needsHuman: false },
        evidence: {},
      }) as never;
    const eol = finding({ fingerprint: "eol", ruleId: "levi.eol.nodejs", tool: "levi-eol", file: ".nvmrc", message: "Upgrade to Node.js 22 (supported)" });
    const refs = () => [ref("F1", { finding: eol }), ref("D1", { kind: "dependency", dep: dep() })];
    expect(await apply(plan([item("P1", ["F1"]), item("P2", ["D1"])], refs()))).toBe(0);
    expect(git(root, "show", `${branch()}:.nvmrc`)).toBe("22");
    expect(log()[0]).toContain("okdep");
    expect(io.err()).toContain("✓ P2 done");
    ok = false;
    git(root, "branch", "-D", branch());
    await apply(plan([item("P1", ["D1"])], refs()));
    expect(io.err()).toMatch(/✗ P1 failed/);
  });

  it("opens a draft PR when asked", async () => {
    start({ ".github/workflows/ci.yml": "on: push\njobs: {}\n" });
    programs.set("gh", ghWith("https://github.com/a/b/pull/1"));
    const remote = repo();
    git(remote, "config", "receive.denyCurrentBranch", "ignore");
    git(root, "remote", "add", "origin", remote);
    const p = plan([item("P1", ["A"])], [ref("A", { finding: wf("a", "excessive-permissions") })]);
    await apply(p, { pr: true, rescan: true });
    expect(io.err()).toContain("draft PR: https://github.com/a/b/pull/1");
    expect(git(remote, "branch", "--list", "levi/*")).not.toBe("");
  });
});

describe("workflow fixers", () => {
  it("resolves references with git, tags first", async () => {
    const id = (c: string) => c.repeat(40);
    let rows = "";
    programs.set("git", () => rows);
    rows = `${id("1")}\trefs/heads/v1\n${id("2")}\trefs/tags/v1\n${id("3")}\trefs/tags/v1^{}\nnoise`;
    expect(await gitHubResolver("a/b", "v1")).toBe(id("3"));
    rows = `${id("1")}\trefs/heads/v1`;
    expect(await gitHubResolver("a/b", "v1")).toBe(id("1"));
    rows = "";
    expect(await gitHubResolver("a/b", "v1")).toBeNull();
    expect(await gitHubResolver("a/b", "$(x)")).toBeNull();
    programs.set("git", () => ({ exitCode: 128 }));
    expect(await gitHubResolver("a/b", "v1")).toBeNull();
    expect((await pinActions(`- uses: a/b@${SHA}`, async () => "x")).pinned).toEqual([]);
  });

  it("edits only what it understands", () => {
    expect(addDefaultPermissions("on: push\n").changed).toBe(false);
    const step = (rest: string) => `steps:\n  - name: x\n    uses: actions/checkout@v4\n${rest}`;
    expect(disablePersistCredentials(step("\n    # note\n    with:\n      ref: x\n  - run: y\n")).text).toContain("    with:\n      persist-credentials: false\n      ref: x");
    expect(disablePersistCredentials(step("    with: { ref: x }\n")).changed).toBe(0);
    expect(disablePersistCredentials(step("    with:\n      persist-credentials: true\n")).changed).toBe(0);
    expect(disablePersistCredentials("uses: actions/checkout@v4\nother: 1").text).toBe("uses: actions/checkout@v4\nwith:\n  persist-credentials: false\nother: 1");
  });
});
