import { existsSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { resetSandboxProbe } from "../src/agents/sandbox.js";
import { dependabot, repoReport } from "../src/commands/dependabot.js";
import { Config } from "../src/config/schema.js";
import { trustValue } from "../src/config/user.js";
import type { RepoResult } from "../src/deps/fleet.js";
import { cloneTestCommand, runSuite } from "../src/fix/run-tests.js";
import { clonesDir, fleetHome, freshClone, git as levisGit } from "../src/git/clones.js";
import * as exec from "../src/util/exec.js";
import { limitWork } from "../src/util/pool.js";
import { agents } from "./agents.js";
import { registries } from "./registry-world.js";
import { answers, asked, capture, commit, git, isolate, programs, ran, repo, setTty, tmp, write } from "./support.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig()));
vi.mock("@inquirer/prompts", async () => (await import("./support.js")).fakePrompts());
// Two runs within one second would want the same branch.
let stamp = 0;
vi.mock("../src/git/worktree.js", async (orig) => ({ ...(await orig<object>()), runStamp: () => `s${++stamp}` }));

const home = isolate();
process.env.XDG_CACHE_HOME = path.join(home, ".cache");
/** Programs that "exist": the sandbox wants a real file. */
const bins = tmp();

let io: ReturnType<typeof capture>;
beforeEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  io = capture();
  programs.clear();
  ran.length = answers.length = asked.length = 0;
  setTty(false);
  limitWork(null);
  resetSandboxProbe();
  agents({});
  registries();
  rmSync(clonesDir(), { recursive: true, force: true });
  writeFileSync(path.join(home, ".gitconfig"), "");
  rmSync(path.join(home, ".config/levi"), { recursive: true, force: true }); // approvals
});

const lock = (deps: Record<string, string>) =>
  JSON.stringify({
    lockfileVersion: 3,
    packages: {
      "": { dependencies: deps },
      ...Object.fromEntries(Object.entries(deps).map(([n, version]) => [`node_modules/${n}`, { version, resolved: `https://registry.npmjs.org/${n}/-/${n}-${version}.tgz` }])),
    },
  });

/** A repository "on github.com": git is sent to a directory instead. Returns the place to commit to. */
function onGitHub(name: string, files: Record<string, string>): string {
  const dir = repo(files);
  git(dir, "config", "--global", `url.${dir}.insteadOf`, `https://github.com/${name}.git`);
  return dir;
}

/** npm and friends inside a stand-in for bubblewrap that only looks at what it is asked to start. */
function sandbox(): void {
  vi.spyOn(exec, "which").mockImplementation(async (c) => {
    if (!programs.has(c)) return c === "git" ? "/usr/bin/git" : null;
    const file = path.join(bins, c);
    writeFileSync(file, "");
    return file;
  });
  programs.set("bwrap", (args, o) => {
    const at = args.findLastIndex((a) => path.dirname(a) === bins);
    if (at < 0) return ""; // the probe
    return programs.get(path.basename(args[at]!))!(args.slice(at + 1), { ...o, cwd: args[args.lastIndexOf("--chdir") + 1] });
  });
}

describe("the clone of a repository", () => {
  it("is made with your gh login, and only you can read it", async () => {
    const remote = onGitHub("o/A", { "a.txt": "1\n" });
    const { root, base } = await freshClone("o/A", "main");
    expect(root).toBe(path.join(clonesDir(), "o", "a"));
    expect(base).toBe(git(remote, "rev-parse", "HEAD"));
    expect(statSync(path.dirname(root)).mode & 0o777).toBe(0o700);
    const clone = ran.find((r) => r.args.includes("clone"))!;
    expect(clone.args.slice(-3)).toEqual(["--", "https://github.com/o/A.git", root]);
    expect(clone.opts).toMatchObject({ keepEnv: expect.arrayContaining(["GH_TOKEN"]), env: { GIT_TERMINAL_PROMPT: "0" } });
    expect(git(root, "config", "--local", "--get-all", "credential.https://github.com.helper")).toBe("!gh auth git-credential");
  });

  it("goes back to the newest remote commit, whatever was left in it", async () => {
    const remote = onGitHub("o/a", { "a.txt": "1\n" });
    const { root } = await freshClone("o/a", "main");
    write(root, { "a.txt": "tampered\n", "planted.js": "evil\n", ".levi/.work/keep": "x" });
    commit(root, "local only");
    write(root, { "untracked.js": "evil\n" });
    write(remote, { "a.txt": "2\n" });
    const newest = commit(remote);
    ran.length = 0;
    expect(await freshClone("o/a", "main")).toEqual({ root, base: newest });
    expect(ran.some((r) => r.args.includes("clone"))).toBe(false);
    expect(readFileSync(path.join(root, "a.txt"), "utf8")).toBe("2\n");
    expect([existsSync(path.join(root, "planted.js")), existsSync(path.join(root, "untracked.js"))]).toEqual([false, false]);
  });

  it("keeps the worktrees of an earlier run", async () => {
    onGitHub("o/a", { "a.txt": "1\n" });
    const { root } = await freshClone("o/a", "main");
    write(root, { ".levi/.work/run/x": "x", "other/x": "x" });
    await freshClone("o/a", "main");
    expect([existsSync(path.join(root, ".levi/.work/run/x")), existsSync(path.join(root, "other/x"))]).toEqual([true, false]);
  });

  it("says what git could not do, and can be tried again", async () => {
    onGitHub("o/a", { "a.txt": "1\n" });
    await expect(freshClone("o/a", "gone")).rejects.toThrow(/git clone failed: .*gone/);
    expect((await freshClone("o/a", "main")).base).toMatch(/^[0-9a-f]{40}$/);
    programs.set("git", () => ({ exitCode: 1, stdout: "only on stdout" }));
    await expect(levisGit(tmp(), ["--version"])).rejects.toThrow("failed: only on stdout");
  });

  it("uses the usual places when XDG directories are unset or relative", () => {
    const { XDG_CACHE_HOME, XDG_DATA_HOME } = process.env;
    try {
      process.env.XDG_CACHE_HOME = "relative";
      delete process.env.XDG_DATA_HOME;
      expect(clonesDir()).toBe(path.join(home, ".cache", "levi", "repos"));
      expect(fleetHome()).toBe(path.join(home, ".local", "share", "levi", "dependabot"));
    } finally {
      Object.assign(process.env, { XDG_CACHE_HOME, XDG_DATA_HOME });
    }
  });
});

describe("the test command", () => {
  it("of your own repository is taken as it is", () => {
    expect(cloneTestCommand(tmp(), Config.parse({ fix: { testCommand: ["make", "test"] } }))).toEqual(["make", "test"]);
    expect(cloneTestCommand(tmp(), Config.parse({}))).toBeUndefined();
  });

  it("of a clone needs your approval of exactly that command", () => {
    const dir = path.join(clonesDir(), "o", "approve");
    write(dir, { "package.json": '{"scripts":{"test":"x"}}', "package-lock.json": "{}" });
    const own = (testCommand?: string[]) => cloneTestCommand(dir, Config.parse({ fix: { testCommand } }));
    expect([own(), own(["make", "test"]), own([])]).toEqual([undefined, undefined, undefined]);
    trustValue(dir, "fix.testCommand", ["make", "test"]);
    expect(own(["make", "test"])).toEqual(["make", "test"]);
    expect(own(["make", "test", "evil"])).toBeUndefined();
    expect(own()).toBeUndefined(); // what levi detects is another command
    trustValue(dir, "fix.testCommand", ["npm", "test"]);
    expect(own()).toEqual(["npm", "test"]);
  });
});

describe("installing before the tests", () => {
  const cfg = Config.parse({ fix: { testCommand: ["check"] } });
  const calls = () => ran.filter((r) => ["npm", "pnpm", "yarn", "uv", "check"].includes(r.cmd)).map((r) => [r.cmd, ...r.args].join(" "));
  const project = (files: Record<string, string>) => repo({ ".gitignore": "node_modules\n", ...files });
  beforeEach(() => {
    for (const p of ["npm", "pnpm", "yarn", "check"]) programs.set(p, () => "");
  });

  it("follows the lockfile and never runs install scripts", async () => {
    const lockfiles: Array<[Record<string, string>, string]> = [
      [{ "package-lock.json": "{}" }, "npm ci --ignore-scripts --no-audit --no-fund"],
      [{ "pnpm-lock.yaml": "" }, "pnpm install --frozen-lockfile --ignore-scripts"],
      [{ "yarn.lock": "# yarn lockfile v1\n" }, "yarn install --frozen-lockfile --ignore-scripts"],
      [{ "yarn.lock": "__metadata:\n  version: 8\n" }, "yarn install --immutable"],
    ];
    for (const [files, want] of lockfiles) {
      ran.length = 0;
      expect((await runSuite(project(files), cfg, ["."])).ok).toBe(true);
      expect(calls()).toEqual([want, "check"]);
      // Yarn 2 and later has no option for it, only this setting.
      if (want.startsWith("yarn")) expect(ran.find((r) => r.cmd === "yarn")!.opts.env).toEqual({ YARN_ENABLE_SCRIPTS: "false" });
    }
  });

  it("installs once per directory, and nothing without a lockfile", async () => {
    const root = project({ "package-lock.json": "{}", "web/pnpm-lock.yaml": "", "docs/x": "" });
    await runSuite(root, cfg, [".", "web", "docs", "."]);
    expect(calls().map((c) => c.split(" ")[0])).toEqual(["npm", "pnpm", "check"]);
    expect(ran.find((r) => r.cmd === "pnpm")!.opts.cwd).toBe(path.join(root, "web"));
  });

  it("does not install where git would pick the packages up", async () => {
    const root = repo({ ".gitignore": "/node_modules\n", "package-lock.json": "{}", "web/package-lock.json": "{}" });
    expect(await runSuite(root, cfg, [".", "web"])).toEqual({ ok: null, tail: "", why: "node_modules is not in .gitignore (web), so levi does not install there" });
    expect((await runSuite(repo({ "package-lock.json": "{}" }), cfg, ["."])).why).toBe("node_modules is not in .gitignore, so levi does not install there");
    expect(calls()).toEqual([expect.stringContaining("npm ci")]);
  });

  it("does not call the tests failed when the install failed", async () => {
    const root = project({ "package-lock.json": "{}" });
    programs.set("npm", () => ({ exitCode: 1, stderr: "E404 a@9" }));
    expect(await runSuite(root, cfg, ["."])).toEqual({ ok: null, tail: "", why: "npm ci failed: E404 a@9" });
    programs.set("npm", () => ({ exitCode: 1, stdout: "said on stdout" }));
    expect((await runSuite(root, cfg, ["."])).why).toBe("npm ci failed: said on stdout");
    expect(calls()).not.toContain("check");
  });

  it("says when the tests took too long, and when there are none", async () => {
    programs.set("check", () => ({ exitCode: -1, timedOut: true, stdout: "half" }));
    expect(await runSuite(tmp(), cfg)).toEqual({ ok: false, tail: "half", exit: "exit code -1 (timed out)" });
    expect(await runSuite(tmp(), Config.parse({}))).toEqual({ ok: null, tail: "", why: "no test command" });
  });

  it("builds no Python package outside a sandbox", async () => {
    const root = project({ "uv.lock": "" });
    programs.set("uv", () => "");
    expect((await runSuite(root, cfg, ["."])).ok).toBe(true);
    expect(calls()).toEqual(["uv sync --frozen --no-build", "check"]);
    programs.set("uv", () => ({ exitCode: 2, stderr: "error: x==1 has no usable wheels" }));
    expect((await runSuite(root, cfg, ["."])).why).toBe("uv sync has to build packages, which levi only does in a sandbox");
    programs.set("uv", () => ({ exitCode: 2, stderr: "no network" }));
    expect((await runSuite(root, cfg, ["."])).why).toBe("uv sync failed: no network");
  });

  it.skipIf(process.platform !== "linux")("builds Python packages in a sandbox, also in your own repository", async () => {
    const seen: string[][] = [];
    programs.set("uv", (a) => (seen.push(a), ""));
    sandbox();
    expect((await runSuite(project({ "uv.lock": "" }), cfg, ["."])).ok).toBe(true);
    expect(seen).toEqual([["sync", "--frozen"]]);
    expect(ran.some((r) => r.cmd === "uv")).toBe(false); // only through bwrap
  });
});

describe("levi dependabot over other repositories", () => {
  let root: string;
  let alerts: Record<string, object[]>;
  let prs: Record<string, object[]>;
  let created: () => string | { exitCode: number; stderr: string };
  const alert = (name: string, o: object = {}) => ({
    number: 1,
    ecosystem: "npm",
    name,
    manifest: "package-lock.json",
    severity: "high",
    range: "< 1.0.1",
    fixed: "1.0.1",
    id: "GHSA-aaaa-bbbb-cccc",
    summary: "bad",
    kind: "general",
    ...o,
  });
  const files = (dep: string, more: Record<string, string> = {}) => ({
    ".gitignore": "node_modules\n",
    "package.json": JSON.stringify({ scripts: { test: "x" }, dependencies: { [dep]: "1.0.0" } }),
    "package-lock.json": lock({ [dep]: "1.0.0" }),
    ...more,
  });
  const config = (testCommand: string[]) => ({ ".levi/config.yaml": JSON.stringify({ version: 1, fix: { testCommand } }) });
  /** The state of the suite in the sandbox. */
  let suite: () => string | { exitCode: number };
  let tests = 0;

  beforeEach(() => {
    root = repo();
    alerts = {};
    prs = {};
    tests = 0;
    suite = () => "";
    created = () => "https://github.com/o/x/pull/9";
    programs.set("gh", (args) => {
      const s = args.join(" ");
      const name = /repos\/(o\/\w+)/.exec(s)?.[1]?.toLowerCase() ?? args[args.indexOf("-R") + 1]?.toLowerCase().replace("github.com/", "") ?? "";
      if (s.includes("dependabot/alerts")) return (alerts[name] ?? []).map((a) => JSON.stringify(a)).join("\n");
      if (args[0] === "api") return JSON.stringify({ archived: false, default_branch: "main", permissions: { push: true } });
      if (s.startsWith("pr list")) return JSON.stringify(s.includes("--author") ? (prs[name] ?? []) : []);
      if (s.startsWith("pr create")) return created();
      return { exitCode: 1, stderr: "unexpected" };
    });
    programs.set("npm", (args, o) => {
      if (args[0] === "test" || args[0] === "run") return (tests++, suite());
      const spec = args.find((x) => /.@\d/.test(x));
      if (args[0] !== "install" || !spec) return "";
      const [name, version] = spec.split("@") as [string, string];
      const pkg = JSON.parse(readFileSync(path.join(o.cwd!, "package.json"), "utf8"));
      writeFileSync(path.join(o.cwd!, "package.json"), JSON.stringify({ ...pkg, dependencies: { ...pkg.dependencies, [name]: version } }));
      writeFileSync(path.join(o.cwd!, "package-lock.json"), lock({ ...pkg.dependencies, [name]: version }));
      return "";
    });
  });

  const go = (o: object = {}) => dependabot(root, { yes: true, agent: false, repo: ["o/x"], ...o });
  const json = () => JSON.parse(io.out());
  const newest = () => {
    const dir = path.join(fleetHome(), ".levi/private/reports");
    const f = readdirSync(dir).sort((a, b) => statSync(path.join(dir, a)).mtimeMs - statSync(path.join(dir, b)).mtimeMs);
    return readFileSync(path.join(dir, f.at(-1)!), "utf8");
  };
  const branch = (name: string) => git(path.join(clonesDir(), "o", name), "branch", "--list", "levi/*", "--format=%(refname:short)");

  it("needs gh", async () => {
    programs.delete("gh");
    await expect(go()).rejects.toThrow("gh is not installed");
  });

  it("goes on with the others when one cannot be cloned, and does not call that fine", async () => {
    alerts = { "o/gone": [alert("c")] };
    git(root, "config", "--global", `url.${path.join(tmp(), "nothing")}.insteadOf`, "https://github.com/o/gone.git");
    expect(await go({ repo: ["o/gone"], json: true })).toBe(1);
    expect(json().results).toMatchObject([{ repo: "o/gone", tests: "not run", error: expect.stringContaining("git clone failed") }]);
    expect(io.err()).toMatch(/✗ .*o\/gone.*git clone failed/);
    expect(newest()).toContain("- Stopped: git clone failed");
  });

  it("runs nothing of a clone without a sandbox, and pushes nothing untested", async () => {
    onGitHub("o/x", files("c"));
    alerts = { "o/x": [alert("c")] };
    // Without a sandbox levi does not start npm there either: nothing gets updated.
    expect(await go({ trustAll: true, pr: true, json: true })).toBe(2);
    expect(json().results).toMatchObject([{ repo: "o/x", commits: 0, tests: "not run" }]);
    expect(tests).toBe(0);
    expect(ran.some((r) => r.cmd === "npm" || r.args[0] === "push")).toBe(false);
  });

  it("works once on a repository named twice", async () => {
    alerts = { "o/x": [alert("c")] };
    expect(await go({ repo: ["o/x", "o/x", "O/X"], dryRun: true, json: true })).toBe(0);
    expect(json().repos.map((r: { repo: string }) => r.repo)).toEqual(["o/x"]);
  });

  it("shows what is open, worst first, and leaves out what is not severe enough", async () => {
    alerts = { "o/low": [alert("a", { severity: "low" })], "o/high": [alert("b"), alert("m", { kind: "malware", severity: "critical" })], "o/also": [alert("b")] };
    const pr = (number: number, conclusion: string) => ({ number, author: { login: "app/dependabot", is_bot: true }, isCrossRepository: false, headRefName: "x", statusCheckRollup: [{ conclusion }] });
    prs = { "o/low": [pr(3, "SUCCESS")], "o/high": [pr(4, "FAILURE"), pr(5, "SUCCESS")] };
    expect(await go({ repo: ["o/low", "o/also", "o/high"], dryRun: true, json: true })).toBe(0);
    expect(json().repos.map((r: { repo: string }) => r.repo)).toEqual(["o/high", "o/also", "o/low"]);
    expect(io.err()).toMatch(/1 critical, 1 high · 2 Dependabot PR\(s\), checks fail on 1/);
    expect(io.err()).toContain("#4, #5: what they update is read once the work starts");
    expect(io.err()).toMatch(/for you:.* m .*malware/);

    io = (vi.restoreAllMocks(), capture());
    await go({ repo: ["o/low", "o/high"], dryRun: true, json: true, minSeverity: "medium" });
    expect(json().repos).toMatchObject([
      { repo: "o/high", prs: [{ number: 4 }, { number: 5 }] },
      { repo: "o/low", alerts: [], prs: [] },
    ]);
    io = (vi.restoreAllMocks(), capture());
    programs.set("gh", () => ({ exitCode: 1, stderr: "gh: Not Found (HTTP 404)" }));
    await go();
    expect(io.err()).toMatch(/not read · 0 Dependabot PR/);
  });

  describe.skipIf(process.platform !== "linux")("in a sandbox", () => {
    beforeEach(() => sandbox());

    it("does not run a test command nobody approved", async () => {
      onGitHub("o/x", files("c", config(["npm", "run", "evil"])));
      alerts = { "o/x": [alert("c")] };
      expect(await go({ json: true, pr: true })).toBe(2);
      expect(json().results).toMatchObject([{ tests: "not run", testNote: "you have not approved its test command", commits: 1 }]);
      expect(tests).toBe(0);
      expect(io.err()).toContain("1 branch(es) not pushed, because their tests did not pass");
      expect(ran.some((r) => r.args[0] === "push")).toBe(false);
      expect(newest()).toContain("Tests: **not run** (you have not approved its test command)");
    });

    it("takes the command from the repository when you trust its config", async () => {
      onGitHub("o/x", files("c", config(["npm", "run", "check"])));
      onGitHub("o/y", files("c"));
      onGitHub("o/z", { ...files("c"), "package.json": '{"dependencies":{"c":"1.0.0"}}' });
      alerts = { "o/x": [alert("c")], "o/y": [alert("c")], "o/z": [alert("c")] };
      expect(await go({ repo: ["o/x", "o/y", "o/z"], trustAll: true, json: true })).toBe(2);
      const by = Object.fromEntries(json().results.map((r: RepoResult) => [r.repo, [r.tests, r.testNote]]));
      expect(by).toEqual({ "o/x": ["pass", ""], "o/y": ["pass", ""], "o/z": ["not run", "levi found no test command"] });
      expect(tests).toBe(2);
      expect(existsSync(path.join(root, ".levi"))).toBe(false); // the report is not put in this project
    });

    it("asks which repositories and which commands, and remembers the approval", async () => {
      onGitHub("o/x", files("c"));
      onGitHub("o/y", files("c"));
      alerts = { "o/x": [alert("c")], "o/y": [alert("c", { severity: "low" })] };
      const both = { yes: false, repo: ["o/x", "o/y"] };
      setTty(true);
      answers.push([]);
      expect(await go(both)).toBe(0);
      expect(io.err()).toContain("No repository chosen");
      expect(existsSync(clonesDir())).toBe(false);

      type Q = { choices: Array<{ name: string; checked?: boolean }> };
      answers.push(
        (q: Q) => (expect(q.choices.map((c) => c.checked)).toEqual([true, false]), ["o/x", "o/y"]),
        (q: Q) => (expect(q.choices.map((c) => c.name)).toEqual(["o/x: npm test", "o/y: npm test"]), ["o/x"]),
        (q: { message: string }) => (expect(q.message).toContain("Start on 2 repositories?"), true),
        ["o/y"],
      );
      expect(await go(both)).toBe(2);
      expect(io.err()).toMatch(/o\/x.*tests pass/);
      expect(io.err()).toMatch(/o\/y.*tests not run \(you have not approved/);
      expect(tests).toBe(1);
      expect(ran.filter((r) => r.args[0] === "push").map((r) => r.opts.cwd)).toEqual([path.join(clonesDir(), "o", "y")]); // you chose it, untested

      asked.length = 0;
      answers.push(true, []);
      await go({ yes: false });
      expect(asked.map((q) => q.split(" ").slice(0, 2).join(" "))).toEqual(["Start on", "Push which"]);
    });

    it("says where code goes, or that no agent is there", async () => {
      onGitHub("o/x", files("c"));
      alerts = { "o/x": [alert("c")] };
      setTty(true);
      answers.push([], false);
      await go({ yes: false, agent: undefined });
      expect(io.err()).toContain("no agent is available");
      expect(io.err()).toContain("Nothing was changed.");
      agents({ ollama: () => "" });
      answers.push([], 2, false);
      await go({ yes: false, agent: undefined, backend: "ollama" });
      expect(io.err()).toContain("Code goes to: this machine");
      expect(branch("x")).toBe("");
    });

    it("tells when a branch could not be published, and leaves failing ones here", async () => {
      onGitHub("o/x", files("c"));
      alerts = { "o/x": [alert("c")] };
      created = () => ({ exitCode: 1, stderr: "no permission" });
      expect(await go({ trustAll: true, pr: true })).toBe(1);
      expect(io.err()).toContain("draft PR not opened: gh pr create failed: no permission");
      expect(newest()).not.toContain("Draft PR:");

      ran.length = 0;
      suite = () => ({ exitCode: 1 });
      expect(await go({ trustAll: true, pr: true })).toBe(2);
      expect(ran.some((r) => r.args[0] === "push")).toBe(false);
      expect(newest()).toMatch(/Tests: \*\*fail\*\* \(the tests already fail on the default branch/);
    });

    it("reports a repository whose own policy cannot be read", async () => {
      onGitHub("o/x", files("c", { ".levi/dep-policy.yaml": "minAgeDays: [oops\n" }));
      alerts = { "o/x": [alert("c")] };
      expect(await go({ json: true })).toBe(1);
      expect(json().results).toMatchObject([{ repo: "o/x", commits: 0, error: expect.any(String) }]);
      expect(branch("x")).toBe("");
    });
  });

  it("writes one line per package, without paths of this computer", () => {
    const candidate = (o: object = {}) => ({ ecosystem: "npm", name: "a", version: "1.1.0", from: "1.0.0", dir: ".", reason: "vulnerability", ...o });
    const item = (outcome: string, o: object = {}, c: object = {}) => ({ outcome, detail: "", update: { candidate: candidate(c), alerts: [], prs: [], ...o } });
    const base = { repo: "o/a", root: "/clone/o/a", base: "x", commits: 2, branch: "levi/x", tests: "fail", testNote: "a | b", manual: [] };
    const text = repoReport({
      ...base,
      items: [
        item("done", { prs: [12, 3], severity: "high", alerts: [{ id: "GHSA-1" }] }),
        {
          ...item("adapted", { prs: [3] }, { name: "b", dir: "web", from: undefined }),
          detail: `edited /clone/o/a/x.js and ${os.homedir()}/y`,
          decision: { candidate: candidate({ name: "b", dir: "web", from: undefined, version: "1.2.0" }) },
        },
        item("held", { prs: [99] }, { name: "c" }),
      ],
    } as unknown as RepoResult);
    expect(text).toContain("Tests: **fail** (a \\| b)");
    expect(text).toContain("ask for: #3, #12. ");
    expect(text).not.toContain("#99"); // not on the branch
    expect(text).toContain("| `npm:a` | 1.0.0 → 1.1.0 | high | updated | GHSA-1 |");
    expect(text).toContain("| `npm:b` in `web` | ? → 1.2.0 | — | updated, code adapted by an agent | edited ./x.js and ~/y |");
    expect(text).toContain("| `npm:c` | 1.0.0 → 1.1.0 | — | held by the gate | — |");
    expect(repoReport({ ...base, root: "", branch: undefined, items: [] } as unknown as RepoResult)).toBe("- Nothing left to update: the code is ahead of the alerts and pull requests.");
  });
});
