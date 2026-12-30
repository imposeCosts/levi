import { existsSync, readFileSync, symlinkSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { applyPlan, workFor } from "../src/commands/autopilot.js";
import { fix } from "../src/commands/fix.js";
import type { LedgerEntry } from "../src/config/schema.js";
import { addSetting, fixPackageSettings, isPackageSetting } from "../src/deps/package-settings.js";
import { packageManagerFindings } from "../src/detect/package-managers.js";
import { neverFixed } from "../src/fix/scope.js";
import type { Plan } from "../src/plan/plan.js";
import { agents } from "./agents.js";
import { capture, commit, finding, git, isolate, levi, programs, repo, saveFindings, tmp, write } from "./support.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig()));
isolate();
let io: ReturnType<typeof capture>;
beforeEach(() => {
  vi.restoreAllMocks();
  io = capture();
  programs.clear();
  agents({});
  programs.set("pnpm", () => "");
});

const PNPM = "install --frozen-lockfile --lockfile-only --ignore-scripts --ignore-pnpmfile";
const LOCK = "lockfileVersion: '9.0'\n";
const WORKSPACE = "allowBuilds:\n  esbuild: true\n\n# why these are here\noverrides:\n  'fflate@<0.7.5': ^0.7.5\n";
const read = (root: string, f: string) => readFileSync(path.join(root, f), "utf8");
const fixIn = (root: string) => fixPackageSettings(root, packageManagerFindings(root).filter(isPackageSetting));

describe("adding package manager settings", () => {
  it("adds what pnpm misses in one commit, and keeps the rest of the file", async () => {
    const root = repo({ "package.json": "{}", "pnpm-lock.yaml": LOCK, "pnpm-workspace.yaml": WORKSPACE });
    expect(await fixIn(root)).toMatchObject({ commits: 1, failed: 0 });
    expect(read(root, "pnpm-workspace.yaml")).toBe(`${WORKSPACE}minimumReleaseAge: 10080\nstrictDepBuilds: true\nblockExoticSubdeps: true\n`);
    expect(packageManagerFindings(root)).toEqual([]);
    expect(git(root, "show", "--name-only", "--format=%s", "HEAD")).toBe("build: harden package manager settings\n\npnpm-workspace.yaml");
  });
  it("asks pnpm whether what is locked may still be installed", async () => {
    const files = { "package.json": "{}", "pnpm-lock.yaml": LOCK, "pnpm-workspace.yaml": WORKSPACE };
    const young = (...p: string[]) => ({
      exitCode: 1,
      stderr: `Error: ERR_PNPM_MINIMUM_RELEASE_AGE_VIOLATION\n${p.map((x) => `        ${x} was published at 2026-12-20T08:09:58.661Z, within the minimumReleaseAge cutoff (2026-12-19T22:14:44.079Z)`).join("\n")}`,
    });
    const with_ = async (reply: Parameters<typeof programs.set>[1]) => {
      programs.set("pnpm", reply);
      const root = repo(files);
      return { root, ...(await fixIn(root)) };
    };
    const held = await with_((a) => (expect(a.join(" ")).toBe(PNPM), young("systeminformation@5.33.37", "@o/b@1.0.0-rc.1")));
    expect(held).toMatchObject({ commits: 1, failed: 1 });
    expect(held.notes.at(-1)).toMatch(/minimumReleaseAge left for you \(installs would fail: systeminformation@5\.33\.37, @o\/b@1\.0\.0-rc\.1 in the lockfile/);
    expect(read(held.root, "pnpm-workspace.yaml")).toBe(`${WORKSPACE}strictDepBuilds: true\nblockExoticSubdeps: true\n`);
    expect((await with_(() => young(...[1, 2, 3, 4, 5, 6, 7].map((i) => `p${i}@1.0.0`)))).notes.at(-1)).toContain("p5@1.0.0 and 2 more");
    // No answer is not a pass: the change stays, and the report says that nobody checked it.
    expect((await with_(() => ({ exitCode: 1, stderr: "ENOTFOUND registry\nx" }))).notes.at(-1)).toContain("not checked with pnpm (ENOTFOUND registry)");
    expect((await with_(() => ({ exitCode: 1 }))).notes.at(-1)).toContain("not checked with pnpm (pnpm failed)");
    expect((await with_(() => Promise.reject(new Error("no sandbox")) as never)).notes.at(-1)).toContain("not checked with pnpm (no sandbox)");
    expect((await with_(() => "")).notes).toHaveLength(3);
  });
  it("creates the file next to the lockfile it is for", async () => {
    const root = repo({ "web/package.json": "{}", "web/package-lock.json": '{"packages":{}}', "app/yarn.lock": "__metadata:\n  version: 8\n" });
    expect(await fixIn(root)).toMatchObject({ commits: 1, failed: 0 });
    expect([read(root, "web/.npmrc"), read(root, "app/.yarnrc.yml")]).toEqual(["min-release-age=7\nallow-git=none\n", "npmMinimalAgeGate: 7d\n"]);
    // Scripts may be needed to build a dependency: that stays a person's choice.
    expect(packageManagerFindings(root).map((f) => f.ruleId)).toEqual(["ci.packages.install-scripts"]);
  });
  it("leaves to a person what would break the project or was set on purpose", async () => {
    const git1 = repo({ "package.json": "{}", "package-lock.json": '{"packages":{"node_modules/a":{"resolved":"git+ssh://git@github.com/o/a.git#1"}}}' });
    expect((await fixIn(git1)).notes).toEqual(["added .npmrc: min-release-age = 7", ".npmrc: allow-git left for you (the lockfile has git packages, which would no longer install)"]);
    const tar = repo({
      "pnpm-lock.yaml": `${LOCK}packages:\n  a@https://x/a.tgz:\n    resolution: {tarball: https://x/a.tgz}\n`,
      "pnpm-workspace.yaml": "minimumReleaseAge: 0\nstrictDepBuilds: true\n",
    });
    const r = await fixIn(tar);
    expect(r).toMatchObject({ commits: 0, failed: 2 });
    expect(r.notes.join("\n")).toMatch(/minimumReleaseAge left for you \(it is set already[\s\S]*blockExoticSubdeps left for you \(the lockfile has git or tarball packages/);
    expect(git(tar, "status", "--porcelain")).toBe("");
  });
  it("writes through no link and into no ignored file", async () => {
    const out = tmp();
    write(out, { rc: "secret=1\n" });
    const linked = repo({ "package-lock.json": "{}" });
    symlinkSync(path.join(out, "rc"), path.join(linked, ".npmrc"));
    commit(linked);
    expect((await fixIn(linked)).notes.join()).toContain("refusing to write through a symlink");
    expect(read(out, "rc")).toBe("secret=1\n");
    const ignored = repo({ "package-lock.json": "{}", ".gitignore": ".npmrc\n" });
    expect(await fixIn(ignored)).toMatchObject({ commits: 0, failed: 2, notes: [expect.stringContaining("in .gitignore"), expect.anything()] });
    expect(existsSync(path.join(ignored, ".npmrc"))).toBe(false);
  });
  it("takes a change back when the check still reports it", async () => {
    for (const files of [{}, { "pnpm-workspace.yaml": WORKSPACE }] as Array<Record<string, string>>) {
      const root = repo({ "pnpm-lock.yaml": LOCK, ...files });
      const found = packageManagerFindings(root).find((f) => f.ruleId.endsWith("install-scripts"))!;
      const detect = await import("../src/detect/package-managers.js");
      vi.spyOn(detect, "packageManagerFindings").mockReturnValue([found]);
      const r = await fixPackageSettings(root, [found]);
      vi.restoreAllMocks();
      expect(r.notes.join()).toContain("still reports it");
      expect(git(root, "status", "--porcelain")).toBe("");
    }
  });
  it("edits only a form it can check", () => {
    const y = { file: "pnpm-workspace.yaml", key: "a", value: true };
    expect([addSetting("", y), addSetting("b: 1", y), addSetting("b: 1\r\n", y)]).toEqual(["a: true\n", "b: 1\na: true\n", "b: 1\r\na: true\r\n"]);
    for (const text of ["{b: 1}", "- b", "a: false\n", "b: [", "just text", "b: 1\n---\nc: 2\n"]) expect(addSetting(text, y), text).toBeNull();
    const rc = { file: ".npmrc", key: "a", value: 7 };
    expect([addSetting("x=1", rc), addSetting("a=0\n", rc), addSetting("[section]\nx=1\n", rc)]).toEqual(["x=1\na=7\n", null, null]);
  });
});

describe("findings in files no agent may change", () => {
  const plan = (found: LedgerEntry[]) =>
    ({
      createdAt: "2026-01-01T00:00:00Z",
      items: [{ id: "P1", title: "Harden pnpm", priority: "next", kind: "config", severity: "low", refs: found.map((_, i) => `F${i}`), manualSteps: [], commands: [] }],
      context: { refs: found.map((f, i) => ({ ref: `F${i}`, kind: "finding", severity: "low", label: f.title, finding: f })), stats: {} },
    }) as unknown as Plan;
  const entries = (root: string) => packageManagerFindings(root).map((f) => finding({ ...f }));

  it("are fixed by levi secure --apply without calling an agent", async () => {
    const root = repo({ "package.json": "{}", "pnpm-lock.yaml": LOCK, "pnpm-workspace.yaml": WORKSPACE, ".gitignore": ".levi/\n" });
    levi(root);
    const a = agents({ "claude-code": () => "<status>fixed</status>", codex: () => "<status>fixed</status>" });
    expect(await applyPlan(root, plan(entries(root)), path.join(root, "plan.json"), { yes: true, rescan: false, context: false })).toBe(0);
    expect(io.err()).toContain("✓ P1 done · 1 commit");
    expect(Object.values(a).flatMap((b) => b.calls)).toEqual([]);
    expect(git(root, "status", "--porcelain")).toBe(""); // the checkout is as it was
  });
  it("never go to the fix agent, and say why nothing was done", async () => {
    expect(["package.json", "web/.npmrc", ".github/workflows/a.yml", ".claude/settings.json"].map(neverFixed)).toEqual([true, true, true, true]);
    expect(neverFixed("src/a.ts")).toBe(false);
    const f = finding({ fingerprint: "secret1", ruleId: "secrets.token", file: "package.json", message: "A token in package.json" });
    expect(workFor(plan([f]).items[0]!, plan([f]).context.refs)).toMatchObject({ code: [], settings: [], ci: [], manual: [f.title] });
    const root = repo({ "package.json": "{}" });
    const state = levi(root);
    saveFindings(state, [f]);
    const a = agents({ codex: () => "", "claude-code": () => "" });
    expect(await fix(root, { ids: ["secret1"] })).toBe(1);
    expect(io.err()).toMatch(/no agent may change package\.json[\s\S]*A token in package\.json/);
    expect(Object.values(a).flatMap((b) => b.calls)).toEqual([]);
    const s = repo({ "pnpm-lock.yaml": LOCK, "pnpm-workspace.yaml": "minimumReleaseAge: 0\nstrictDepBuilds: true\nblockExoticSubdeps: true\n" });
    levi(s);
    expect(await applyPlan(s, plan(entries(s)), path.join(s, "plan.json"), { yes: true, rescan: false, context: false })).toBe(1);
    expect(io.err()).toMatch(/✗ P1 failed\n.*minimumReleaseAge left for you/);
  });
});
