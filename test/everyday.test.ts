import { existsSync, readFileSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { editor } from "../src/commands/editor.js";
import { hookInstall, hookRemove, hookRun } from "../src/commands/hook.js";
import { status } from "../src/commands/status.js";
import { undo } from "../src/commands/undo.js";
import { resumableRun } from "../src/commands/autopilot.js";
import { ProjectState } from "../src/config/state.js";
import { scanAgentTooling } from "../src/detect/agent-tooling.js";
import { answers, asked, capture, commit, finding, git, isolate, levi, programs, ran, repo, sarif, saveFindings, tmp, write } from "./support.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig()));
vi.mock("@inquirer/prompts", async () => (await import("./support.js")).fakePrompts());
isolate();

let root: string;
let io: ReturnType<typeof capture>;
const branches = () => git(root, "branch", "--format=%(refname:short)").split("\n");
function branch(name: string) {
  git(root, "checkout", "-q", "-b", name, "main");
  write(root, { f: name });
  const at = commit(root, `work on ${name}`);
  git(root, "checkout", "-q", "main");
  return at;
}

beforeEach(() => {
  vi.restoreAllMocks();
  io = capture();
  programs.clear();
  ran.length = answers.length = asked.length = 0;
  root = repo();
});

describe("levi status", () => {
  it("says what is open, what waits and what to do next", async () => {
    await status(root, { json: true });
    expect(JSON.parse(io.out())).toMatchObject({ setUp: false, next: "levi go", lastScan: null });
    saveFindings(levi(root), [finding(), finding({ fingerprint: "b", status: "fixed" })]);
    commit(root, "levi");
    await status(root, {});
    expect(io.err()).toMatch(/1 open: 1 high[\s\S]*Next: levi secure --apply/);
    branch("levi/fix-1");
    branch("mine");
    await status(root, {});
    expect(io.err()).toMatch(/waiting for you: levi\/fix-1 \(1 commit\)[\s\S]*Next: levi pr levi\/fix-1/);
    expect(io.err()).not.toContain("mine");
  });
});

describe("levi undo", () => {
  it("deletes levi's branch, closes its pull request and says how to go back", async () => {
    const at = branch("levi/fix-1");
    git(root, "remote", "add", "origin", tmp());
    programs.set("gh", (a) => (a[1] === "list" ? '[{"number":7,"url":"https://github.com/o/r/pull/7"}]' : ""));
    answers.push(false, true);
    await undo(root, undefined, {}, true);
    expect(branches()).toContain("levi/fix-1");
    expect(await undo(root, undefined, {}, true)).toBe(0);
    expect(branches()).toEqual(["main"]);
    expect(ran.filter((r) => r.cmd === "gh").at(-1)!.args).toEqual(["pr", "close", "7"]);
    expect(io.err()).toContain(`git branch levi/fix-1 ${at.slice(0, 12)}`);
  });

  it("does not touch other branches, or work that is not committed", async () => {
    branch("mine");
    branch("levi/a");
    await expect(undo(root, "mine", { yes: true })).rejects.toThrow("only removes its own");
    await expect(undo(root, "levi/a", {}, false)).rejects.toThrow("add --yes");
    git(root, "checkout", "-q", "levi/a");
    await expect(undo(root, "levi/a", { yes: true })).rejects.toThrow("you are on");
    git(root, "checkout", "-q", "main");
    const elsewhere = path.join(tmp(), "wt");
    git(root, "worktree", "add", "-q", elsewhere, "levi/a");
    await expect(undo(root, "levi/a", { yes: true })).rejects.toThrow("remove that worktree first");
    git(root, "worktree", "remove", elsewhere);
    const home = path.join(new ProjectState(root).workDir, "worktrees", "a");
    git(root, "worktree", "add", "-q", home, "levi/a");
    write(home, { "new.txt": "mine" });
    await expect(undo(root, "levi/a", { yes: true })).rejects.toThrow("not committed");
    expect(existsSync(path.join(home, "new.txt"))).toBe(true);
    expect(branches()).toEqual(["levi/a", "main", "mine"]);
  });

  it("also forgets a run that stopped on the branch", async () => {
    branch("levi/a");
    const state = levi(root);
    write(state.workDir, { "runs/secure-1.json": JSON.stringify({ id: "secure-1", items: {}, done: false, worktree: { branch: "levi/a", path: "x", base: "y" } }) });
    expect(resumableRun(state)).not.toBeNull();
    await undo(root, "levi/a", { yes: true });
    expect(resumableRun(state)).toBeNull();
  });
});

describe("levi hook", () => {
  const hook = () => path.join(root, ".git/hooks/pre-commit");
  const leaks =
    (found: boolean, old = false) =>
    (a: string[]) => {
      if (old && a[0] === "git") return { exitCode: 1, stderr: 'Error: unknown command "git" for "gitleaks"' };
      writeFileSync(a[a.indexOf("--report-path") + 1]!, sarif(found ? [{ ruleId: "aws", file: "k.js", line: 3, text: "AKIA-SECRET" }] : []));
      return "";
    };

  it("installs and removes its own hook only", async () => {
    const cli = path.join(tmp("it's "), "cli.js");
    writeFileSync(cli, "");
    await hookInstall(root, cli);
    expect(statSync(hook()).mode & 0o111).toBeTruthy();
    expect(readFileSync(hook(), "utf8")).toContain(`it'\\''s `);
    expect(await hookInstall(root, cli)).toBe(0);
    await hookRemove(root);
    expect(existsSync(hook())).toBe(false);
    write(root, { ".git/hooks/pre-commit": "#!/bin/sh\nmine\n" });
    await expect(hookInstall(root, cli)).rejects.toThrow("already");
    await expect(hookRemove(root)).rejects.toThrow("not levi's");
    git(root, "config", "core.hooksPath", ".husky/_");
    await expect(hookInstall(root, cli)).rejects.toThrow(".husky/_");
  });

  it("stops a commit with a secret, without repeating it", async () => {
    for (const old of [false, true]) {
      programs.set("gitleaks", leaks(true, old));
      expect(await hookRun(root)).toBe(1);
    }
    expect(io.err()).toContain("k.js:3  Possible secret (aws)");
    expect(io.err()).not.toContain("AKIA");
    programs.set("gitleaks", leaks(false));
    expect(await hookRun(root)).toBe(0);
  });

  it("stops when it could not check", async () => {
    expect(await hookRun(root)).toBe(1);
    programs.set("gitleaks", () => ({ exitCode: 2, stderr: "boom" }));
    expect(await hookRun(root)).toBe(1);
    expect(io.err()).toContain("could not look for secrets");
  });

  it("gates packages only when their files are staged", async () => {
    programs.set("gitleaks", leaks(false));
    write(root, { "requirements.txt": "left-pad\n" });
    expect(await hookRun(root)).toBe(0);
    git(root, "add", "-A");
    expect(await hookRun(root)).toBe(2);
    expect(io.err()).toContain("commit stopped because of the packages");
  });
});

describe("levi editor", () => {
  it("writes instructions that levi's own check accepts", async () => {
    await expect(editor(root, {}, false)).rejects.toThrow("add --yes");
    await editor(root, { yes: true });
    expect(readFileSync(path.join(root, ".claude/skills/levi/SKILL.md"), "utf8")).toMatch(/^---\nname: levi\n/);
    expect(existsSync(path.join(root, ".cursor/commands/levi.md"))).toBe(true);
    git(root, "add", "-A");
    expect(scanAgentTooling(root).findings).toEqual([]);
    write(root, { ".cursor/commands/levi.md": "mine" });
    await expect(editor(root, { yes: true })).rejects.toThrow("--force");
    expect(await editor(root, { yes: true, only: "claude" })).toBe(0);
  });

  it("does not write through a link", async () => {
    symlinkSync(tmp(), path.join(root, ".claude"));
    await expect(editor(root, { yes: true })).rejects.toThrow("symlink");
  });
});
