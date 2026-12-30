import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { AgentTask } from "../src/agents/backend.js";
import { fix, stillReported } from "../src/commands/fix.js";
import { runScan } from "../src/commands/scan.js";
import type { ProjectState } from "../src/config/state.js";
import { nextSteps } from "../src/fix/next-steps.js";
import { packageDir } from "../src/fix/scope.js";
import { openDraftPr } from "../src/git/pull-request.js";
import { createWorktree, headCommit, removeWorktree } from "../src/git/worktree.js";
import { agents } from "./agents.js";
import { answers, asked, capture, ctrlC, finding, ghWith, git, isolate, levi, programs, ran, repo, sarif, saveFindings, tmp, write } from "./support.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig()));
vi.mock("@inquirer/prompts", async () => (await import("./support.js")).fakePrompts());
isolate();

const only = { rules: ["builtin"], secrets: false, sca: false, trivy: false, ci: false, agentTooling: false, appChecks: false, modelFiles: false, eol: false };
const VULN = 'exports.q = (x) => "SELECT " + x;\n';
const SAFE = 'exports.q = (x) => "SELECT " + Number(x);\n';
const TESTS = ["node", "-e", "process.exit(require('fs').readFileSync('src/db.js','utf8').includes('BROKEN') ? 1 : 0)"];
const reply = (status = "fixed", o = "") => `<status>${status}</status><rationale>why | not</rationale><test_note>pass a string</test_note>${o}`;
const ACCEPT = "REVIEW: ACCEPT\nREASON: fine";

let root: string;
let state: ProjectState;
let io: ReturnType<typeof capture>;

/** Reports a line for every risky thing still in src/db.js of the directory it runs in. */
function scanner(_a: string[], o: { cwd?: string }) {
  const text = existsSync(path.join(o.cwd!, "src/db.js")) ? readFileSync(path.join(o.cwd!, "src/db.js"), "utf8") : "";
  return sarif([
    ...(text.includes('" + x') ? [{ ruleId: "sqli", severity: "8.0", snippet: "SELECT + x" }] : []),
    ...(text.includes("eval(") ? [{ ruleId: "eval", severity: "8.0", snippet: "eval" }] : []),
  ]);
}
const edit = (t: AgentTask, text: string, file = "src/db.js") => write(t.ctx.root, { [file]: text });

async function start(fixCfg: object = {}, extra: object = {}, files: Record<string, string> = {}) {
  root = repo({ "src/db.js": VULN, ...files });
  state = levi(root, { scanners: only, fix: { regressionTests: { enabled: false }, ...fixCfg }, ...extra });
  programs.set("opengrep", scanner);
  await runScan(root, { minSeverity: "low", verify: false });
}
const report = () =>
  readFileSync(
    path.join(
      state.reportsDir,
      readdirSync(state.reportsDir).find((f) => f.startsWith("fix-"))!,
    ),
    "utf8",
  );
const branch = () => git(root, "branch", "--list", "levi/fix-*", "--format=%(refname:short)");

beforeEach(() => {
  vi.restoreAllMocks();
  io = capture();
  programs.clear();
  ran.length = answers.length = asked.length = 0;
});

describe("levi fix", () => {
  it("needs a scan first, and says when nothing matches", async () => {
    await expect(fix(repo(), {})).rejects.toThrow("run `levi init` and `levi scan` first");
    await start();
    expect(await fix(root, { ids: ["nope"] })).toBe(0);
    expect(io.err()).toContain("nothing to fix");
  });

  it("commits a patch that passes every gate, on its own branch", async () => {
    await start({ testCommand: TESTS });
    writeFileSync(path.join(root, "src/db.js"), `${VULN}// mine\n`); // uncommitted work stays out of it
    const both = (t: AgentTask) => (t.role === "review" ? ACCEPT : (edit(t, SAFE), reply()));
    const a = agents({ codex: both, "claude-code": both });
    expect(await fix(root, { backend: undefined, max: 1 })).toBe(0);
    expect(io.err()).toContain("you have uncommitted changes");
    expect(git(root, "show", `${branch()}:src/db.js`)).toBe(SAFE.trim());
    expect(readFileSync(path.join(root, "src/db.js"), "utf8")).toContain("// mine");
    expect(git(root, "log", "-1", "--format=%B", branch())).toMatch(/^fix\(security\): [\s\S]*levi-finding: [\s\S]*Tests: pass a string/);
    expect(state.ledger().findings[0]).toMatchObject({ status: "triaged", fix: { branch: branch() } });
    expect(a["claude-code"].calls.map((c) => c.role)).toEqual(["fix"]);
    const review = a.codex.calls.find((c) => c.role === "review")!; // another model than the fixer
    expect(review.prompt).toContain("Number(x)");
    expect(review.prompt).not.toContain("why | not"); // blind: not told what the fixer says
    expect(report()).toMatch(/\| committed \|.*why \\\| not/);
    expect(report()).toContain("Patches: ");
    expect(readdirSync(path.join(state.workDir, "worktrees"))).toEqual([]);
  });

  it("sends the reason back and gives up after the retries", async () => {
    await start({ retries: 3, review: false });
    const tries = [
      (t: AgentTask) => edit(t, "{}", "package.json"),
      (t: AgentTask) => edit(t, `${VULN}// tweak\n`),
      (t: AgentTask) => edit(t, `${SAFE}eval(1);\n`),
      (t: AgentTask) => edit(t, "{}", ".github/workflows/x.yml"),
    ];
    const a = agents({ codex: (t) => (tries.shift()!(t), reply()) });
    expect(await fix(root, {})).toBe(1);
    const prompts = a.codex.calls.map((c) => c.prompt);
    expect(prompts[1]).toContain("You changed files outside what a fix may touch (package.json)");
    expect(prompts[2]).toMatch(/The scanner still reports \S*sqli at src\/db.js:1/);
    expect(prompts[3]).toMatch(/Your change introduced: \S*eval at src\/db.js:1/);
    expect(io.err()).toContain("no fixes were committed");
    expect(branch()).toBe("");
    expect(report()).toContain("| rejected |");
    expect(report()).toContain("not reviewed");
  });

  it("asks a reviewer again who gave no verdict, and then rejects", async () => {
    for (const [answers, code, reviews] of [
      [["let me see <tool_call>", ACCEPT], 0, 2],
      [["", ""], 1, 2],
    ] as const) {
      await start({ retries: 0 });
      const left = [...answers];
      const a = agents({ codex: (t) => (t.role === "review" ? left.shift()! : (edit(t, SAFE), reply())) });
      expect(await fix(root, {})).toBe(code);
      expect(a.codex.calls.filter((c) => c.role === "review")).toHaveLength(reviews);
    }
    expect(io.err()).toContain("the reviewer gave no verdict");
  });

  it("rejects a patch that breaks the tests or that the reviewer refuses", async () => {
    await start({ testCommand: TESTS });
    let n = 0;
    let a = agents({ codex: (t) => (t.role === "review" ? "REVIEW: REJECT\nREASON: weak" : (edit(t, n++ ? SAFE : `${SAFE}// BROKEN\n`), reply())) });
    expect(await fix(root, {})).toBe(1);
    expect(a.codex.calls.map((c) => c.role)).toEqual(["fix", "fix", "review"]);
    expect(a.codex.calls[1]!.prompt).toContain("The test suite fails with your change");
    expect(io.err()).toContain("A reviewer rejected the patch: weak");

    a = agents({ codex: (t) => (t.role === "review" ? Promise.reject(new Error("down")) : (edit(t, SAFE), reply())) });
    expect(await fix(root, {})).toBe(1);
    expect(a.codex.calls.filter((c) => c.role === "review")).toHaveLength(2);
    expect(io.err()).toContain("review failed: down");
  });

  it("does not gate on tests that already fail", async () => {
    await start({ testCommand: ["node", "-e", "process.exit(1)"], review: false });
    agents({ codex: (t) => (edit(t, SAFE), reply()) });
    expect(await fix(root, {})).toBe(0);
    expect(io.err()).toContain("tests already fail on HEAD");
    expect(report()).toContain("tests not gated");
  });

  it("records what the agent says when it does not patch", async () => {
    await start();
    for (const [answer, outcome] of [
      [reply("false_positive"), "false_positive"],
      [reply("not_fixable", "<root_cause>in a library</root_cause>"), "not_fixable"],
      ["", "agent made no changes"],
    ] as const) {
      agents({ codex: () => answer });
      expect(await fix(root, {})).toBe(1);
      expect(io.err()).toContain(outcome);
    }
    expect(state.ledger().findings[0]!.note).toContain("fix agent: likely false positive");
    agents({ codex: () => Promise.reject(new Error("crashed")) });
    expect(await fix(root, {})).toBe(1);
    expect(io.err()).toContain("— crashed");
  });

  it("fails closed when the scanner cannot check the patch", async () => {
    await start();
    agents({
      codex: (t) => {
        edit(t, SAFE);
        programs.set("opengrep", () => ({ exitCode: 2, stderr: "no memory" }));
        return reply();
      },
    });
    expect(await fix(root, {})).toBe(1);
    expect(io.err()).toContain("could not re-scan to verify the fix: opengrep");
  });

  it("treats secrets by their own scanner and reminds to rotate them", async () => {
    await start({ review: false }, { scanners: { ...only, secrets: true } });
    saveFindings(state, [finding({ fingerprint: "gitleaks:1", tool: "gitleaks", ruleId: "aws-key", title: "Possible secret (aws-key)" })]);
    programs.set("gitleaks", (a) => (writeFileSync(a[a.indexOf("--report-path") + 1]!, sarif([])), ""));
    agents({
      codex: (t) => {
        edit(t, SAFE);
        programs.set("opengrep", () => ({ exitCode: 2 })); // not the scanner that found it
        return reply();
      },
    });
    expect(await fix(root, { ids: ["gitleaks:1"] })).toBe(0);
    expect(report()).toContain("rotate any exposed credential");
  });

  it("gates each finding on the tests of its own package", async () => {
    await start({ review: false }, {}, { "package.json": JSON.stringify({ workspaces: ["src"] }), "src/package.json": JSON.stringify({ name: "db", scripts: { test: "x" } }) });
    programs.set("npm", () => "");
    agents({ codex: (t) => (edit(t, SAFE), reply()) });
    expect(await fix(root, {})).toBe(0);
    expect(ran.filter((r) => r.cmd === "npm").map((r) => r.args)).toEqual([
      ["test", "--workspace", "src"],
      ["test", "--workspace", "src"],
    ]);
  });
});

describe("regression tests during a fix", () => {
  const cfg = (required: boolean) => ({ review: false, retries: 1, testCommand: TESTS, regressionTests: { enabled: true, required, retries: 0, fileCommand: ["node", "--test", "{files}"] } });
  const GOOD = `const t = require("node:test"); const a = require("node:assert"); const { q } = require("../src/db");\nt.test("numbers only", () => a.strictEqual(q("1 OR 1"), "SELECT NaN"));\n`;

  it("keeps the proof next to the patch", async () => {
    await start(cfg(true));
    agents({ codex: (t) => (t.role === "test" ? (edit(t, GOOD, "test/db.test.js"), "<status>written</status><asserts>numbers only</asserts>") : (edit(t, SAFE), reply())) });
    expect(await fix(root, {})).toBe(0);
    expect(git(root, "log", "-1", "--format=%B", branch())).toContain("Regression test (fails without this patch, passes with it): test/db.test.js\nnumbers only");
    expect(report()).toContain("✓ `test/db.test.js`");
    expect(report()).toContain("; required");
  }, 60_000);

  it("rejects an unproven patch only when a test is required", async () => {
    await start(cfg(true));
    const answer = (t: AgentTask) => (t.role === "test" ? "<status>not_testable</status><asserts>no way in</asserts>" : (edit(t, SAFE), reply()));
    const a = agents({ codex: answer });
    expect(await fix(root, {})).toBe(1);
    expect(a.codex.calls[2]!.prompt).toContain("No regression test could prove this patch (no way in)");
    expect(report()).toContain("not_testable: no way in");

    await start(cfg(false));
    agents({ codex: answer });
    expect(await fix(root, {})).toBe(0);
    expect(git(root, "log", "-1", "--format=%B", branch())).toContain("Regression test: none — no way in");
  }, 60_000);
});

describe("sharing the branch", () => {
  it("pushes and opens a draft pull request when asked", async () => {
    await start({ review: false });
    agents({ codex: (t) => (edit(t, SAFE), reply()) });
    expect(await fix(root, { pr: true })).toBe(0);
    expect(io.err()).toContain("draft PR not opened: gh is not installed");
    const origin = tmp();
    git(origin, "init", "-q", "--bare");
    git(root, "remote", "add", "origin", origin);
    programs.set("gh", ghWith("https://github.com/o/r/pull/1"));
    git(root, "branch", "-D", branch());
    saveFindings(
      state,
      state.ledger().findings.map((f) => ({ ...f, status: "open" as const })),
    );
    expect(await fix(root, { pr: true, keepWorktree: true })).toBe(0);
    expect(io.err()).toContain("draft PR: https://github.com/o/r/pull/1");
    expect(ran.find((r) => r.cmd === "gh" && r.args[1] === "create")!.args).toContain("--draft");
    const body = ran.find((r) => r.cmd === "gh" && r.args[1] === "create")!.args.at(ran.find((r) => r.cmd === "gh" && r.args[1] === "create")!.args.indexOf("--body") + 1)!;
    expect(body).toContain("**1 commit**");
    expect(body).toContain("**the project's own test suite did not check it**");
    expect(body).not.toContain("| outcome |");
    expect(git(origin, "branch", "--list")).toContain("levi/fix-");
    expect(readdirSync(path.join(state.workDir, "worktrees"))).toHaveLength(1);
  });

  it("reports what failed", async () => {
    root = repo();
    programs.set("gh", (a) => (a[1] === "list" ? "[]" : { exitCode: 1, stderr: "no access" }));
    await expect(openDraftPr(root, { branch: "main", title: "t", body: "b", since: "HEAD" })).rejects.toThrow("git push failed");
    const origin = tmp();
    git(origin, "init", "-q", "--bare");
    git(root, "remote", "add", "origin", origin);
    await expect(openDraftPr(root, { branch: "main", title: "t", body: "b", since: "HEAD" })).rejects.toThrow("gh pr create failed: no access");
  });

  it("asks what to do next until you are done", async () => {
    root = repo();
    const base = git(root, "rev-parse", "HEAD");
    const b = { root, branch: "main", base, body: "b", commits: 1, prOpened: false };
    const menus: number[] = [];
    const pick = (v: string) => (o: { choices: unknown[] }) => (menus.push(o.choices.length), v);
    const origin = tmp();
    git(origin, "init", "-q", "--bare");
    answers.push(pick("diff"), pick("pr"), pick("pr"), pick("keep"));
    programs.set("gh", ghWith("url"));
    const p = nextSteps(b, true);
    await p;
    expect(io.err()).toContain("draft PR not opened: git push failed");
    expect(menus).toEqual([3, 3, 3, 3]);
    git(root, "remote", "add", "origin", origin);
    answers.push(pick("pr"), pick("keep"));
    await nextSteps(b, true);
    expect(menus.slice(4)).toEqual([3, 2]); // no second pull request
    answers.push(ctrlC());
    await nextSteps(b, true);
    answers.push(new Error("tty gone"));
    await expect(nextSteps(b, true)).rejects.toThrow("tty gone");
  });
});

describe("worktrees and scope", () => {
  it("puts worktrees where the config says and replaces a stale one", async () => {
    root = repo();
    const wt = await createWorktree(root, "/unused", "levi/x", "../wts");
    expect(wt.path).toBe(path.resolve(root, "../wts/levi_x"));
    await expect(createWorktree(root, "/unused", "levi/x", "../wts")).rejects.toThrow(/git worktree add .* failed/);
    await removeWorktree(root, wt, true);
    expect(git(root, "branch", "--list")).toBe("* main");
    await expect(createWorktree(tmp(), "/unused", "b")).rejects.toThrow("is not a git repository");
    expect(await headCommit(tmp())).toBeUndefined();
  });

  it("finds the package a file belongs to", () => {
    root = tmp();
    write(root, { "a/package.json": "{}", "a/b/c.js": "" });
    expect(packageDir(root, "a/b/c.js")).toBe("a");
    expect(packageDir(root, "x/y.js")).toBe("");
    expect(packageDir(root, "/abs/y.js")).toBe("");
  });

  it("matches a reworded finding by rule and distance", () => {
    const f = { fingerprint: "a", ruleId: "r", file: "x" };
    expect(stillReported(f, [{ fingerprint: "b", ruleId: "r", file: "x" }])).toBeDefined();
    expect(stillReported({ ...f, line: 1 }, [{ fingerprint: "b", ruleId: "r", file: "x", line: 40 }])).toBeUndefined();
  });
});
