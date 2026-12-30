import { existsSync, mkdirSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { dropNestedGit, inProject } from "../src/agents/project-box.js";
import { resetSandboxProbe } from "../src/agents/sandbox.js";
import { applyDecisions } from "../src/commands/deps.js";
import { dependabot, originRepo, repoReport } from "../src/commands/dependabot.js";
import { Config, DepPolicy } from "../src/config/schema.js";
import { byDependabot, planUpdates, readAlert, readOrg, readPr, readRepo, sortAlerts, stillThere } from "../src/deps/dependabot.js";
import type { RepoResult } from "../src/deps/fleet.js";
import { runSuite } from "../src/fix/run-tests.js";
import { clonesDir, fleetHome, freshClone, inClone, ownRepoOnly } from "../src/git/clones.js";
import { createWorktree } from "../src/git/worktree.js";
import { asAgent, Limit, limitWork, locked } from "../src/util/pool.js";
import { agents } from "./agents.js";
import { registries } from "./registry-world.js";
import { answers, asked, capture, commit, git, isolate, levi, programs, ran, repo, setTty, tmp, write } from "./support.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig()));
vi.mock("@inquirer/prompts", async () => (await import("./support.js")).fakePrompts());
const home = isolate();
// Many real git commands per test: slow on a busy computer.
vi.setConfig({ testTimeout: 30_000 });
process.env.XDG_CACHE_HOME = path.join(home, ".cache");

let io: ReturnType<typeof capture>;
beforeEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  io = capture();
  programs.clear();
  ran.length = answers.length = asked.length = 0;
  setTty(false);
  limitWork(null);
  agents({});
  registries();
});

const raw = (o: object = {}) => ({
  number: 1,
  ecosystem: "npm",
  name: "a",
  manifest: "package-lock.json",
  severity: "high",
  range: "< 1.0.1",
  fixed: "1.0.1",
  id: "GHSA-aaaa-bbbb-cccc",
  summary: "bad",
  kind: "general",
  ...o,
});
const alert = (o: object = {}) => readAlert(raw(o))!;
const npmLock = (deps: Record<string, string>, nested: Record<string, string> = {}) =>
  JSON.stringify(
    {
      lockfileVersion: 3,
      packages: {
        "": { dependencies: deps },
        ...Object.fromEntries(Object.entries({ ...deps, ...nested }).map(([n, version]) => [`node_modules/${n}`, { version, resolved: `https://registry.npmjs.org/${n}/-/${n}-${version}.tgz` }])),
      },
    },
    null,
    1,
  );
const project = (deps: Record<string, string>, more: Record<string, string> = {}, dir = "") => ({
  [`${dir}package.json`]: JSON.stringify({ dependencies: deps }),
  [`${dir}package-lock.json`]: npmLock(deps),
  ".gitignore": "node_modules\n",
  ...more,
});

describe("reading", () => {
  it("refuses names, paths and versions that could reach a command", () => {
    for (const bad of [
      { name: "--registry=evil" },
      { name: "a; rm -rf ~" },
      { name: "../x" },
      { name: "$(id)" },
      { manifest: "../../etc/package-lock.json" },
      { manifest: "a/../../b" },
      { manifest: "a\nb" },
      { manifest: "" },
      { severity: "urgent" },
      { number: "1" },
      { ecosystem: "npm x" },
    ])
      expect(readAlert(raw(bad)), JSON.stringify(bad)).toBeNull();
    expect(alert({ fixed: "1.0 --x" }).fixed).toBeUndefined();
    expect(alert({ name: "@s/p", manifest: "/web/package-lock.json" })).toMatchObject({ name: "@s/p", manifest: "web/package-lock.json" });
    expect(alert({ name: "github.com/a/b/v2", ecosystem: "go" }).name).toBe("github.com/a/b/v2");
  });

  it("takes a pull request for Dependabot's only when GitHub says so", () => {
    const ok = { number: 1, author: { login: "app/dependabot", is_bot: true }, isCrossRepository: false, headRefName: "x" };
    expect(byDependabot(ok)).toBe(true);
    expect(byDependabot({ ...ok, author: { login: "dependabot", is_bot: false }, headRefName: "dependabot/npm/a" })).toBe(false);
    expect(byDependabot({ ...ok, author: { login: "app/dependabot", is_bot: false } })).toBe(false);
    expect(byDependabot({ ...ok, isCrossRepository: true })).toBe(false);
  });

  it("leaves malware, missing fixes and other ecosystems to you", () => {
    const { usable, manual } = sortAlerts([
      alert({ kind: "malware" }),
      alert({ summary: "Malware in a" }),
      alert({ name: "b", fixed: null }),
      alert({ name: "actions/checkout", ecosystem: "actions" }),
      alert({ name: "c" }),
    ]);
    expect(usable.map((a) => a.name)).toEqual(["c"]);
    expect(manual.join("\n")).toMatch(/malware: remove it[\s\S]*no fixed version[\s\S]*does not update actions/);
    expect(manual).toHaveLength(3);
  });

  it("says why it leaves a repository alone", async () => {
    let info: object = { default_branch: "main", permissions: { push: true } };
    let own: unknown[] = [];
    let bot = "[]";
    let raws = "";
    programs.set("gh", (a) => {
      const s = a.join(" ");
      if (s.includes("alerts")) return raws;
      if (a[0] === "api") return JSON.stringify(info);
      return s.includes("--author") ? bot : JSON.stringify(own);
    });
    const read = () => readRepo(tmp(), "o/a", "levi/");
    expect(await readRepo(tmp(), "../x", "levi/")).toMatchObject({ skip: "not a repository name" });
    expect(ran).toEqual([]);
    expect((await read()).skip).toBeUndefined();
    raws = `${JSON.stringify(raw())}\n${JSON.stringify(raw({ name: "--evil" }))}`;
    bot = "rubbish";
    expect(await read()).toMatchObject({ alerts: [{ name: "a" }], unread: ["1 alert(s) in a form levi does not accept", "pull requests: gh gave no answer"] });
    raws = "{";
    expect((await read()).unread[0]).toContain("GitHub's answer could not be read");
    own = [{ number: 4, isCrossRepository: true, headRefName: "levi/dependabot-x" }];
    expect((await read()).skip).toBeUndefined(); // a fork can name a branch like that
    own = [{ number: 5, isCrossRepository: false, headRefName: "levi/dependabot-x" }];
    expect((await read()).skip).toContain("#5 is still open");
    for (const branch of [undefined, "--upload-pack=x"]) {
      info = { default_branch: branch };
      expect((await read()).skip).toBe("no default branch");
    }
  });

  it("collects the repositories of an organisation from alerts and pull requests", async () => {
    let search: string | { exitCode: number; stderr: string } = JSON.stringify([
      { repository: { nameWithOwner: "o/pr" } },
      { repository: { nameWithOwner: "o/a" } },
      {},
      { repository: { nameWithOwner: "--x" } },
    ]);
    programs.set("gh", (a) => {
      const s = a.join(" ");
      if (s.includes("orgs/o/dependabot")) return [raw({ repo: "o/a" }), raw({ repo: "o/a", number: 2 }), raw({ repo: "../../x" }), raw()].map((x) => JSON.stringify(x)).join("\n");
      if (s.startsWith("search")) return search;
      return s.includes("graphql") ? "" : a[0] === "api" ? '{"default_branch":"main","permissions":{"push":true}}' : "[]";
    });
    expect((await readOrg(tmp(), "o", "levi/")).repos.map((r) => [r.repo, r.alerts.length])).toEqual([
      ["o/a", 2],
      ["o/pr", 0],
    ]);
    search = { exitCode: 1, stderr: "rate limit\nmore" };
    expect((await readOrg(tmp(), "o", "levi/")).unread).toEqual(["repositories that only have pull requests: rate limit"]);
  });

  it("holds what a range it cannot read is about", () => {
    const root = repo(project({ a: "1.0.0" }));
    // Not readable counts as affected, so there is no version known to be clean of it.
    expect(planUpdates(root, [alert({ range: "all of them" })], []).updates).toMatchObject([{ candidate: { version: "1.0.1" } }]);
    expect(stillThere(root, { candidate: { ecosystem: "npm", name: "a", version: "1.0.1", dir: ".", reason: "vulnerability" }, alerts: [alert({ range: "all of them" })], prs: [] })).toEqual([
      "1.0.0",
    ]);
  });

  it("finds the repository of the checkout", async () => {
    const root = repo();
    expect(await originRepo(root)).toBeNull();
    git(root, "remote", "add", "origin", "x");
    for (const [url, name] of [
      ["git@github.com:o/a.git", "o/a"],
      ["https://github.com/o/a", "o/a"],
      ["https://github.com.evil.example/o/a", null],
      ["https://gitlab.com/o/a", null],
    ] as const) {
      git(root, "remote", "set-url", "origin", url);
      expect(await originRepo(root)).toBe(name);
    }
  });
});

describe("what to update", () => {
  it("takes one version for all alerts on a package, per directory", () => {
    const root = repo({ ...project({ a: "1.0.0", b: "1.0.0" }), ...project({ a: "1.0.0" }, {}, "web/") });
    const list = [
      alert({ number: 1 }),
      alert({ number: 2, range: "< 1.1.0", fixed: "1.1.0", severity: "critical" }),
      alert({ number: 3, manifest: "web/package-lock.json" }),
      alert({ number: 4, name: "b", range: ">= 5.0.0, < 5.0.1", fixed: "5.0.1" }),
    ];
    const { updates, manual } = planUpdates(root, list, []);
    expect(updates.map((u) => [u.candidate.name, u.candidate.dir, u.candidate.from, u.candidate.version, u.severity])).toEqual([
      ["a", ".", "1.0.0", "1.1.0", "critical"],
      ["a", "web", "1.0.0", "1.0.1", "high"],
    ]);
    expect(manual).toEqual([]); // b is not affected any more
  });

  it("does not pick a fix that another alert is about", () => {
    const root = repo(project({ a: "1.0.0" }));
    const two = [alert(), alert({ range: ">= 1.0.1, < 2.0.0", fixed: "2.0.0" })];
    expect(planUpdates(root, two, []).updates[0]!.candidate.version).toBe("2.0.0");
    const never = [alert(), alert({ range: ">= 0", fixed: "2.0.0" })];
    expect(planUpdates(root, never, [])).toMatchObject({ updates: [], manual: [expect.stringContaining("no version fixes all")] });
  });

  it("takes the pull request's version when it is higher and clean", () => {
    const root = repo(project({ a: "1.0.0", c: "1.0.0" }));
    const pr = (version: string, name = "a", from = "1.0.0") => ({ pr: 7, dir: ".", ecosystem: "npm" as const, name, version, from });
    expect(planUpdates(root, [alert()], [pr("1.1.0")]).updates[0]).toMatchObject({ candidate: { version: "1.1.0", reason: "vulnerability" }, prs: [7] });
    expect(planUpdates(root, [alert({ range: "< 1.0.1 || = 1.1.0" })], [pr("1.1.0")]).updates[0]).toMatchObject({ candidate: { version: "1.0.1" }, prs: [] });
    expect(planUpdates(root, [], [pr("2.0.0", "c")]).updates[0]).toMatchObject({ candidate: { name: "c", from: "1.0.0", reason: "outdated" } });
    expect(planUpdates(root, [], [pr("0.9.0", "c", "0.8.0")]).updates).toEqual([]); // behind the code
  });

  it("does not follow a link out of the repository", () => {
    const outside = tmp();
    write(outside, project({ a: "1.0.0" }));
    const root = repo();
    symlinkSync(outside, path.join(root, "web"));
    commit(root);
    expect(planUpdates(root, [alert({ manifest: "web/package-lock.json" })], [])).toMatchObject({ updates: [], manual: [expect.stringContaining("escapes")] });
  });

  it("reads a pull request without checking it out, and only what it asks for", async () => {
    const remote = repo(project({ a: "1.0.0" }));
    const base = git(remote, "rev-parse", "HEAD");
    git(remote, "checkout", "-qb", "x");
    write(remote, { "package.json": '{"dependencies":{"a":"1.1.0"}}', "package-lock.json": npmLock({ a: "1.1.0" }, { inner: "3.0.0" }), "run.sh": "evil\n" });
    commit(remote);
    git(remote, "update-ref", "refs/pull/7/head", "HEAD");
    git(remote, "checkout", "-q", "main");
    write(remote, { "ci.yml": "x" });
    commit(remote);
    git(remote, "update-ref", "refs/pull/8/head", "HEAD");
    const root = tmp();
    git(root, "clone", "-q", remote, ".");
    expect(await readPr(root, base, 7)).toEqual({ changes: [{ pr: 7, dir: ".", ecosystem: "npm", name: "a", version: "1.1.0", from: "1.0.0" }] });
    expect(existsSync(path.join(root, "run.sh"))).toBe(false);
    expect((await readPr(root, base, 8)).why).toContain("no lockfile levi can read (ci.yml)");
    expect((await readPr(root, base, 9)).why).toContain("could not be read");
    const clones = await import("../src/git/clones.js");
    const real = clones.git;
    const spy = vi.spyOn(clones, "git").mockImplementation((cwd, args, net) => (args[0] === "update-ref" ? Promise.reject(new Error("locked")) : real(cwd, args, net)));
    expect((await readPr(root, base, 7)).changes).toHaveLength(1); // a reference left behind harms nothing
    spy.mockRestore();
    await readPr(root, base, 7); // and the next run clears it
    expect(git(root, "for-each-ref", "refs/levi")).toBe("");
  });
});

describe("limits", () => {
  it("never runs more than allowed, and goes on after a failure", async () => {
    const l = new Limit(3);
    let now = 0;
    let most = 0;
    const work = Array.from({ length: 20 }, (_, i) =>
      l
        .run(async () => {
          most = Math.max(most, ++now);
          await new Promise((r) => setTimeout(r, 1 + (i % 3)));
          now--;
          if (i % 4 === 0) throw new Error("x");
        })
        .catch(() => {}),
    );
    await Promise.all(work);
    expect([most, now]).toEqual([3, 0]);
  });

  it("locks per key and starts no agent once there is a reason to stop", async () => {
    const order: string[] = [];
    await Promise.all([
      locked("k", async () => {
        await new Promise((r) => setTimeout(r, 5));
        order.push("1");
      }),
      locked("k", async () => void order.push("2")),
      locked("other", async () => void order.push("0")),
    ]);
    expect(order).toEqual(["0", "1", "2"]);
    limitWork({ agents: 1, tests: 1, stop: () => "budget" });
    await expect(asAgent(async () => 1)).rejects.toThrow("not started: budget");
  });
});

describe("cloned repositories", () => {
  it("knows its clones, and refuses other names", async () => {
    mkdirSync(path.join(clonesDir(), "o", "a"), { recursive: true });
    expect([inClone(path.join(clonesDir(), "o", "a")), inClone(clonesDir()), inClone(tmp()), inClone(`${clonesDir()}-x`)]).toEqual([true, false, false, false]);
    const link = path.join(tmp(), "l");
    symlinkSync(path.join(clonesDir(), "o", "a"), link);
    expect(inClone(link)).toBe(true);
    for (const bad of ["../../x", "o/..", "-o/a", "o/a/b", "o"]) await expect(freshClone(bad, "main")).rejects.toThrow("is not owner/name");
  });

  it("runs nothing of a clone without a sandbox", async () => {
    resetSandboxProbe();
    const dir = path.join(clonesDir(), "o", "nobox");
    mkdirSync(dir, { recursive: true });
    programs.set("npm", () => "ran");
    await expect(inProject(dir, ["npm", "test"], { timeoutMs: 1000 })).rejects.toThrow("only runs in a sandbox");
    const s = await runSuite(dir, Config.parse({ fix: { testCommand: ["npm", "test"] } }));
    expect(s).toMatchObject({ ok: null, why: expect.stringContaining("sandbox") });
    expect(ran.filter((r) => r.cmd === "npm")).toEqual([]);
    expect((await inProject(tmp(), ["npm", "test"], { timeoutMs: 1000 })).stdout).toBe("ran"); // your own
    resetSandboxProbe();
  });

  it.skipIf(process.platform !== "linux")("keeps .git out of reach in the sandbox", async () => {
    resetSandboxProbe();
    const dir = path.join(clonesDir(), "o", "box");
    write(dir, { ".git": "gitdir: /x\n", "sub/a": "" });
    programs.set("bwrap", () => "");
    await inProject(path.join(dir, "sub"), ["/bin/sh", "-c", ""], { timeoutMs: 1000, keepEnv: ["NPM_TOKEN"] });
    const { args, opts } = ran.filter((r) => r.cmd === "bwrap").at(-1)!;
    const i = args.findIndex((a, k) => a === "--ro-bind" && args[k + 1] === path.join(dir, ".git"));
    expect(i).toBeGreaterThan(args.indexOf("--bind"));
    expect(args[args.lastIndexOf("--chdir") + 1]).toBe(path.join(dir, "sub"));
    expect(opts.keepEnv).toBeUndefined(); // no registry token for code levi fetched
    expect(opts.env).toMatchObject({ pnpm_config_pm_on_fail: "ignore" }); // no package manager the repository picked
    expect(args.join(" ")).not.toMatch(/\.claude|\.ssh/);
    resetSandboxProbe();
  });

  it("removes repositories that code planted", () => {
    const d = repo({ "a/b": "" });
    write(d, { "a/.git/config": "[core]\nfsmonitor=evil\n", "node_modules/x/.GIT/config": "", "c/.git": "gitdir: ../evil\n" });
    dropNestedGit(d);
    expect([
      existsSync(path.join(d, ".git", "HEAD")),
      existsSync(path.join(d, "a/.git")),
      existsSync(path.join(d, "node_modules/x/.GIT")),
      existsSync(path.join(d, "c/.git")),
      existsSync(path.join(d, "a/b")),
    ]).toEqual([true, false, false, false, true]);
  });

  it("puts back what the tests change in a worktree", async () => {
    const root = repo({ "a.js": "1\n", "run.sh": "echo changed > a.js; echo x > made.txt; rm b.js; exit 1\n", "b.js": "b\n" });
    const wt = await createWorktree(root, path.join(tmp(), "w"), "t/x");
    write(wt.path, { "a.js": "agent\n", "new.js": "agent\n" });
    expect((await runSuite(wt.path, Config.parse({ fix: { testCommand: ["/bin/sh", "run.sh"] } }))).ok).toBe(false);
    expect(
      git(wt.path, "status", "--porcelain")
        .split("\n")
        .map((l) => l.trim()),
    ).toEqual(["M a.js", "?? new.js"]);
    expect(readFileSync(path.join(wt.path, "a.js"), "utf8")).toBe("agent\n");
  });
});

it("gates the version the tool picked, not only the one it was asked for", async () => {
  const root = repo({ "package.json": '{"dependencies":{"p":"1.0.0"}}', "package-lock.json": npmLock({ p: "1.0.0", t: "1.0.0", u: "1.0.0" }) });
  registries({ fresh: ["t"] });
  const pick = (version: string) => programs.set("npm", (a, o) => (writeFileSync(path.join(o.cwd!, "package-lock.json"), npmLock({ p: "1.0.0", t: "1.0.0", u: "1.0.0", [a[1]!]: version })), ""));
  const d = (name: string) => ({
    candidate: { ecosystem: "npm" as const, name, version: "1.0.1", from: "1.0.0", reason: "vulnerability" as const },
    gate: { verdict: "allow" as const, reasons: [], signals: [], needsHuman: false },
    final: "allow" as const,
  });
  const wt = await createWorktree(root, path.join(tmp(), "w"), "t/gate");
  pick("1.1.0");
  const other = d("t");
  await applyDecisions(wt, [other], DepPolicy.parse({}), null);
  expect(other).toMatchObject({ final: expect.stringMatching(/hold|block/), note: expect.stringContaining("t@1.1.0") });
  const good = d("u");
  await applyDecisions(wt, [good], DepPolicy.parse({}), null);
  expect(good).toMatchObject({ final: "allow", applied: expect.any(String), candidate: { version: "1.1.0" } });
  pick("1.0.0"); // the vulnerable version stays
  const stays = { ...d("u"), candidate: { ...d("u").candidate, from: "1.1.0", version: "1.2.0" } };
  await applyDecisions(wt, [stays], DepPolicy.parse({}), null);
  expect(stays).toMatchObject({ final: "hold", note: expect.stringContaining("is transitive") });
});

it("takes only manifests and lockfiles from an update in a clone", async () => {
  resetSandboxProbe();
  programs.set("bwrap", () => "");
  const root = path.join(clonesDir(), "o", "odd");
  mkdirSync(root, { recursive: true });
  git(root, "init", "-q", "-b", "main");
  write(root, { "requirements.txt": "x==1.0.0\n", "package.json": '{"dependencies":{"v":"1.0.0"}}', "package-lock.json": npmLock({ v: "1.0.0" }) });
  commit(root);
  const wt = await createWorktree(root, path.join(root, ".levi/.work"), "t/odd");
  programs.set("npm", () => "").set("bwrap", (a, o) => (a.includes("install") && write(o.cwd!, { "package-lock.json": npmLock({ v: "1.0.1" }), "index.js": "planted" }), ""));
  const d = {
    candidate: { ecosystem: "npm" as const, name: "v", version: "1.0.1", from: "1.0.0", reason: "vulnerability" as const },
    gate: { verdict: "allow" as const, reasons: [], signals: [], needsHuman: false },
    final: "allow" as const,
  };
  // the stand-in for npm has no real path, which the sandbox needs
  const bin = path.join(tmp(), "npm");
  writeFileSync(bin, "");
  const exec = await import("../src/util/exec.js");
  vi.spyOn(exec, "which").mockImplementation(async (c) => (c === "npm" ? bin : `/usr/bin/${c}`));
  await applyDecisions(wt, [d], DepPolicy.parse({}), null);
  expect(d).toMatchObject({ final: "hold", note: expect.stringContaining("index.js") });
  expect(git(wt.path, "status", "--porcelain")).toBe("");
  resetSandboxProbe();
});

describe("levi dependabot", () => {
  /** The tests: each file check.d/<name> says what must hold. */
  const TESTS = ["node", "check.js"];
  // a@1.0.1 needs "new" in a.js, b@1.0.1 needs "new" in b.js; c breaks only together with d.
  const CHECK = `const fs=require("fs");const v=n=>(JSON.parse(fs.readFileSync("package-lock.json")).packages["node_modules/"+n]||{}).version;const s=f=>fs.readFileSync(f,"utf8");
    for(const n of ["a","b"]) if(v(n)==="1.0.1"&&!s(n+".js").includes("new")) process.exit(1);
    if(v("c")==="1.0.1"&&v("d")==="1.0.1") process.exit(1);`;
  let root: string;
  let alerts: object[];
  let prList: object[];
  let info: object;

  /** npm that only edits the files. */
  const npm = (args: string[], o: { cwd?: string }) => {
    const spec = args.find((x) => /.@\d/.test(x));
    if (args[0] !== "install" || !spec) return "";
    const [name, version] = [spec.slice(0, spec.lastIndexOf("@")), spec.slice(spec.lastIndexOf("@") + 1)];
    const at = (f: string) => path.join(o.cwd!, f);
    const deps = { ...JSON.parse(readFileSync(at("package.json"), "utf8")).dependencies, [name]: version };
    writeFileSync(at("package.json"), JSON.stringify({ dependencies: deps }));
    writeFileSync(at("package-lock.json"), npmLock(deps));
    return "";
  };
  const gh = (args: string[]) => {
    const s = args.join(" ");
    if (s.includes("graphql")) return "acme/quiet\n--evil\n";
    if (s.startsWith("search prs")) return "[]";
    if (s.includes("dependabot/alerts")) return alerts.map((a) => JSON.stringify(a)).join("\n");
    if (args[0] === "api") return JSON.stringify(info);
    if (s.startsWith("pr list")) return JSON.stringify(s.includes("--author") ? prList : []);
    if (s.startsWith("pr create")) return "https://github.com/o/a/pull/99";
    return { exitCode: 1, stderr: "unexpected" };
  };
  const start = (names: string[], fix: object = { testCommand: TESTS }) => {
    root = repo(project(Object.fromEntries(names.map((n) => [n, "1.0.0"])), { "check.js": CHECK, "a.js": "old\n", "b.js": "old\n" }));
    levi(root, { fix, scanners: { rules: ["builtin"], secrets: false, ci: false, agentTooling: false, appChecks: false, modelFiles: false } } as never);
    commit(root, "levi");
    const remote = tmp();
    git(remote, "clone", "-q", "--bare", root, ".");
    // Named like GitHub for levi, on disk for git.
    git(root, "remote", "add", "origin", "https://github.com/o/a.git");
    git(root, "config", `url.${remote}.insteadOf`, "https://github.com/o/a.git");
    alerts = names.map((n, i) => raw({ number: i + 1, name: n }));
    prList = [];
    info = { archived: false, default_branch: "main", permissions: { push: true } };
    programs
      .set("gh", gh)
      .set("npm", npm)
      .set("opengrep", () => JSON.stringify({ version: "2.1.0", runs: [] }));
    return remote;
  };
  const adapt = (t: { role: string; label?: string; ctx: { root: string } }) => {
    if (t.role === "review") return "REVIEW: ACCEPT\nREASON: ok";
    const n = /upgrade (\w)/.exec(t.label ?? "")![1]!;
    write(t.ctx.root, { [`${n}.js`]: "new\n" });
    return "<status>fixed</status><summary>ok</summary><needs>none</needs>";
  };
  const branches = () => git(root, "branch", "--list", "levi/*", "--format=%(refname:short)").split("\n").filter(Boolean);
  const subjects = () => git(root, "log", "--format=%s", `main..${branches()[0]}`).split("\n").reverse();
  const pushed = () => ran.filter((r) => r.cmd === "git" && r.args[0] === "push");
  const report = () =>
    readdirSync(path.join(root, ".levi/private/reports"))
      .filter((f) => f.startsWith("dependabot-"))
      .map((f) => readFileSync(path.join(root, ".levi/private/reports", f), "utf8"))
      .join("");

  const go = async (o: object = {}) => dependabot(root, { yes: true, ...o });

  it("changes nothing without a terminal, on a dry run, or when you say no", async () => {
    start(["c"]);
    expect(await go({ yes: false, repo: ["o/a"] })).toBe(0);
    expect(io.err()).toContain("No terminal to ask questions at");
    expect(await go({ dryRun: true, repo: ["o/a"] })).toBe(0);
    expect(existsSync(path.join(clonesDir(), "o", "a", ".git"))).toBe(false);
    expect(branches()).toEqual([]);
    await expect(go({ agents: 9 })).rejects.toThrow("from 1 to 8");
    await expect(go({ budget: Number.NaN })).rejects.toThrow("--budget");
    await expect(go()).rejects.toThrow("no origin on github.com");
  });

  it("says what it cannot read or may not do, never that all is fine", async () => {
    start(["c"]);
    programs.set("gh", (a) => (a.join(" ").includes("alerts") ? { exitCode: 1, stderr: "gh: Not authorized (HTTP 403)" } : gh(a)));
    expect(await go({ repo: ["o/a"] })).toBe(2);
    expect(io.err()).toContain("alerts not read");
    await expect(go({ org: "acme" })).rejects.toThrow("levi dependabot --repo acme/<name>");
    await expect(go({ org: "--x" })).rejects.toThrow("is not the name");
    programs.set("gh", gh);
    alerts = [];
    expect(await go({ org: "acme", dryRun: true })).toBe(0);
    expect(io.err()).toMatch(/switched off, so nothing is known about: acme\/quiet$/m);
    programs.set("gh", (a) => (a.includes("graphql") ? { exitCode: 1, stderr: "gh: no" } : gh(a)));
    expect(await go({ org: "acme", dryRun: true })).toBe(2);
    programs.set("gh", gh);
    info = { archived: true, default_branch: "main", permissions: { push: true } };
    await go({ repo: ["o/a"] });
    info = { default_branch: "main", permissions: { push: false } };
    await go({ repo: ["o/a"] });
    expect(io.err()).toMatch(/skipped: archived[\s\S]*skipped: you cannot push here/);
  });

  it("needs no agent when the tests pass", async () => {
    start(["c"]);
    const a = agents({ codex: adapt });
    const { fixRepo } = await import("../src/deps/fleet.js");
    const r = await fixRepo(await target(), { agent: true, stamp: "s1", stop: () => null });
    expect(r).toMatchObject({ tests: "pass", commits: 1, branch: "levi/dependabot-s1", items: [{ outcome: "done" }] });
    expect(a.codex.calls).toEqual([]);
    expect(git(root, "status", "--porcelain", "--untracked-files=no")).toBe("");
  });

  const target = async () => {
    const { ProjectState } = await import("../src/config/state.js");
    const { readRepo } = await import("../src/deps/dependabot.js");
    const state = new ProjectState(root);
    return { work: await readRepo(root, "o/a", "levi/"), state, cfg: state.config(), base: git(root, "rev-parse", "main"), cloned: false };
  };
  const fix = async (o: object = {}) => (await import("../src/deps/fleet.js")).fixRepo(await target(), { agent: true, stamp: "s1", stop: () => null, ...o });

  it("gives each update that breaks something its own agent, and joins the results", async () => {
    start(["a", "b", "c"]);
    let now = 0;
    let most = 0;
    const a = agents({
      codex: async (t) => {
        if (t.role !== "review") {
          most = Math.max(most, ++now);
          // Stay until the other one is there too, however slow the machine is.
          for (let i = 0; i < 1000 && most < 2; i++) await new Promise((r) => setTimeout(r, 10));
          now--;
        }
        return adapt(t);
      },
    });
    limitWork({ agents: 2, tests: 2 });
    const r = await fix();
    expect(r.items.map((i) => [i.update.candidate.name, i.outcome]).sort()).toEqual([
      ["a", "adapted"],
      ["b", "adapted"],
      ["c", "done"],
    ]);
    expect(r).toMatchObject({ tests: "pass", commits: 5 });
    expect(most).toBe(2);
    expect(a.codex.calls.filter((c) => c.role === "upgrade")).toHaveLength(2);
    expect(branches()).toEqual(["levi/dependabot-s1"]); // the spare ones are gone
    expect(subjects().filter((s) => s.startsWith("fix:"))).toHaveLength(2);
    const made = (grep: string) => git(root, "log", "-1", `--grep=${grep}`, "--format=%(trailers:only)", branches()[0]!);
    expect(made("^fix: ")).toMatch(/^levi-version: \d+\.\d+\.\d+\S*\nlevi-agent: codex\nlevi-reviewer: codex$/);
    expect(made("^deps: ")).toMatch(/levi-version: \S+$/); // no agent had a part in it
    expect(git(root, "worktree", "list").split("\n")).toHaveLength(1);
  });

  it("leaves version and agents out of commits when the config says so", async () => {
    start(["a"]);
    agents({ codex: adapt });
    const t = await target();
    t.cfg.output.commitDetails = false;
    const { fixRepo } = await import("../src/deps/fleet.js");
    expect(await fixRepo(t, { agent: true, stamp: "s1", stop: () => null })).toMatchObject({ commits: 2 });
    expect(git(root, "log", "--format=%B", `main..${branches()[0]}`)).not.toMatch(/levi-(version|agent|reviewer)/);
  });

  it("leaves out what only breaks together, what conflicts and what nobody could repair", async () => {
    start(["c", "d"]);
    agents({ codex: adapt });
    const r = await fix();
    expect(r.items.map((i) => i.outcome).sort()).toEqual(["done", "left-out"]);
    expect(r.items.find((i) => i.outcome === "left-out")!.detail).toContain("works alone, but the tests fail together with");
    expect(r).toMatchObject({ tests: "pass", commits: 1 });

    start(["a", "b"]);
    agents({ codex: (t) => (t.role === "review" ? adapt(t) : (write(t.ctx.root, { "shared.js": `${t.label}\n` }), adapt(t))) });
    const both = await fix();
    expect(both.items.map((i) => i.outcome).sort()).toEqual(["adapted", "left-out"]);
    expect(both.items.find((i) => i.outcome === "left-out")!.detail).toContain("conflict");
    expect(both.tests).toBe("pass");

    start(["a", "c"]);
    const none = await fix({ agent: false });
    expect(none.items.map((i) => [i.update.candidate.name, i.outcome]).sort()).toEqual([
      ["a", "left-out"],
      ["c", "done"],
    ]);
    expect(none.tests).toBe("pass");
  });

  it("reports what a pull request asks for, and those it cannot read", async () => {
    const remote = start(["c"]);
    alerts = [];
    prList = [7, 8].map((number) => ({ number, author: { login: "app/dependabot", is_bot: true }, isCrossRepository: false, headRefName: "x", statusCheckRollup: [{ state: "SUCCESS" }] }));
    const work = tmp();
    git(work, "clone", "-q", remote, ".");
    write(work, { "package.json": '{"dependencies":{"c":"1.0.1"}}', "package-lock.json": npmLock({ c: "1.0.1" }) });
    git(work, "push", "-q", "origin", `${commit(work)}:refs/pull/7/head`);
    git(work, "rm", "-q", "package-lock.json");
    git(work, "push", "-q", "origin", `${commit(work)}:refs/pull/8/head`);
    const r = await fix();
    expect(r).toMatchObject({ tests: "pass", commits: 1, items: [{ outcome: "done", update: { prs: [7] } }] });
    expect(r.manual).toEqual(["Dependabot's pull request #8: levi could not tell which package it updates"]);
    expect(repoReport(r)).toContain("Covers what these Dependabot pull requests ask for: #7.");
  });

  it("has nothing to do when the code is ahead", async () => {
    start(["c"]);
    alerts = [raw({ name: "c", range: "< 0.9.0", fixed: "0.9.0" })];
    expect(await fix()).toMatchObject({ items: [], commits: 0, tests: "not run" });
    expect(branches()).toEqual([]);
  });

  /** npm that does something else in one of the worktrees. */
  const npmIn = (where: RegExp, act: (args: string[], cwd: string, nth: number) => string | { exitCode: number; stderr: string } | undefined) => {
    let n = 0;
    programs.set("npm", (args, o) => (where.test(o.cwd!) ? act(args, o.cwd!, ++n) : undefined) ?? npm(args, o));
  };
  const outcomes = (r: RepoResult) => Object.fromEntries(r.items.map((i) => [i.update.candidate.name, `${i.outcome}: ${i.detail}`]));

  it("survives a worktree that cannot be counted or removed", async () => {
    start(["c"]);
    const wt = await import("../src/git/worktree.js");
    vi.spyOn(wt, "commitCount").mockRejectedValue(new Error("gone"));
    vi.spyOn(wt, "removeWorktree").mockRejectedValue(new Error("busy"));
    const r = await fix();
    vi.restoreAllMocks();
    expect(r.commits).toBe(0);
    expect(r.branch).toBeUndefined();
  });

  it("stops trying when the budget ends halfway", async () => {
    start(["a"]);
    let asked = 0;
    const r = await fix({ stop: () => (asked++ ? "time is up" : null) });
    expect(r).toMatchObject({ tests: "fail", testNote: "the tests fail, and levi stopped: time is up", items: [{ outcome: "done", detail: "" }] });
  });

  it("leaves out an update that cannot be tried on its own", async () => {
    start(["a", "c"]);
    npmIn(/-s1-1$/, (args) => (args[0] === "install" ? { exitCode: 1, stderr: "ERESOLVE" } : undefined));
    expect(outcomes(await fix({ agent: false })).a).toContain("ERESOLVE");

    start(["a", "c"]);
    npmIn(/-s1-1$/, (args) => (args[0] === "ci" ? { exitCode: 1, stderr: "no network" } : undefined));
    expect(outcomes(await fix({ agent: false })).a).toBe("left-out: the tests could not run: npm ci failed: no network");

    start(["a", "c"]);
    git(root, "branch", "levi/dependabot-s1-1"); // the name is taken
    const r = await fix({ agent: false });
    expect(outcomes(r)).toEqual({ a: expect.stringMatching(/left-out: .*levi\/dependabot-s1-1/), c: "done: " });
    expect(r.tests).toBe("pass");
  });

  it("leaves out an update that worked alone and then does not go in", async () => {
    start(["a", "c"]);
    let main = 0;
    npmIn(/-s1$/, (args) => (args[0] === "install" && args.some((x) => x.startsWith("c@")) && ++main > 1 ? { exitCode: 1, stderr: "EINTEGRITY" } : undefined));
    const r = await fix({ agent: false });
    expect(outcomes(r).c).toMatch(/left-out: .*EINTEGRITY/);
    expect(r.commits).toBe(0);
  });

  it("keeps no half-finished branch after an error", async () => {
    start(["a"]);
    git(root, "branch", "levi/dependabot-s1-before");
    const r = await fix();
    expect(r).toMatchObject({ commits: 0, error: expect.stringContaining("levi/dependabot-s1-before") });
    expect(r.branch).toBeUndefined();
    expect(branches()).toEqual(["levi/dependabot-s1-before"]);

    // Tests that delete the whole worktree leave nothing to count or keep.
    start(["c"]);
    npmIn(/-s1$/, (args, cwd) => (args[0] === "ci" ? (rmSync(cwd, { recursive: true, force: true }), { exitCode: 1, stderr: "gone" }) : undefined));
    const gone = await fix();
    expect(gone.commits).toBe(0);
    expect(gone.branch).toBeUndefined();
  });

  it("does not blame an update for tests that failed before, and stops at the budget", async () => {
    start(["c"], { testCommand: ["node", "-e", "process.exit(1)"] });
    const a = agents({ codex: adapt });
    expect(await fix()).toMatchObject({ tests: "fail", testNote: expect.stringContaining("already fail on the default branch"), commits: 1 });
    expect(a.codex.calls).toEqual([]);
    expect(await fix({ stamp: "s2", stop: () => "cost budget reached" })).toMatchObject({ error: "not started: cost budget reached", commits: 0 });
    start(["c"], {});
    expect(await fix()).toMatchObject({ tests: "not run", testNote: "no test command", commits: 1 });
  });

  it("holds a fresh release although Dependabot asks for it", async () => {
    start(["f"]);
    registries({ fresh: ["f"] });
    const r = await fix();
    expect(r.items[0]!.outcome).toMatch(/held|blocked/);
    expect(r).toMatchObject({ commits: 0 });
    expect(branches()).toEqual([]);
  });

  it("asks everything first and pushes only what you choose", async () => {
    const remote = start(["c"]);
    // A checkout whose origin is on GitHub, while git talks to a directory.
    git(root, "config", "--unset", `url.${remote}.insteadOf`);
    const cp = await import("node:child_process");
    programs.set("git", (args, o) => {
      const net = args[0] === "fetch" ? ["-c", `url.${remote}.insteadOf=https://github.com/o/a.git`, ...args] : args;
      const r = cp.spawnSync("git", net, { cwd: o.cwd, encoding: "utf8", env: { ...process.env, ...o.env } });
      return args[0] === "push" ? "" : { exitCode: r.status ?? 1, stdout: r.stdout.trimEnd(), stderr: r.stderr };
    });
    agents({ codex: adapt });
    setTty(true);
    answers.push(3, true, (q: { choices: Array<{ checked: boolean }> }) => (expect(q.choices.every((c) => !c.checked)).toBe(true), []));
    expect(await go({ yes: false })).toBe(0);
    expect(asked[0]).toContain("How many agents");
    expect(asked.at(-1)).toContain("Push which branches");
    expect(io.err()).toMatch(/Code goes to: OpenAI/);
    expect(pushed()).toEqual([]);
    expect(report()).toContain("Tests: pass");

    git(root, "branch", "-D", branches()[0]!);
    answers.push(false);
    expect(await go({ yes: false, agents: 2 })).toBe(0);
    expect(branches()).toEqual([]);

    prList = [{ number: 9, author: { login: "app/dependabot", is_bot: true }, isCrossRepository: false, headRefName: "x", statusCheckRollup: [] }];
    await go({ pr: true });
    expect(io.err()).toMatch(/for you:.* Dependabot's pull request #9: it could not be read/);
    expect(pushed().map((p) => p.args.at(-1))).toEqual(branches().map((b) => `refs/heads/${b}:refs/heads/${b}`));
    expect(io.err()).toContain("draft PR https://github.com/o/a/pull/99");
    expect(ran.filter((r) => r.cmd === "gh").every((r) => !/\b(merge|close|comment|edit)\b|PATCH|DELETE/.test(r.args.slice(0, 4).join(" ")))).toBe(true);
  });

  it("reports runs over other repositories outside the project, and one repository per pull request", () => {
    root = repo();
    levi(root);
    expect([ownRepoOnly({}, root), ownRepoOnly({ org: "x" }, root), ownRepoOnly({ repo: ["o/b"] }, root), ownRepoOnly({}, tmp())]).toEqual([true, false, false, false]);
    expect(realpathSync(fleetHome()).startsWith(realpathSync(home))).toBe(true);
    const r = {
      repo: "o/a",
      root: "/clone/o/a",
      base: "x",
      commits: 1,
      branch: "levi/x",
      tests: "pass",
      testNote: "",
      manual: [`read ${process.env.HOME ?? ""}/x <img src=x> a|b`],
      items: [],
    } as RepoResult;
    const text = repoReport(r);
    expect(text).not.toContain("<img");
    expect(text).toContain("a\\|b");
  });
});
