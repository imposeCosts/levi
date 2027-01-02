import { beforeEach, describe, expect, it, vi } from "vitest";
import { pr } from "../src/commands/pr.js";
import type { LedgerEntry } from "../src/config/schema.js";
import { block, explained, idOf, prBody } from "../src/git/pr.js";
import { inOpenPulls, openDraftPr, sharedAs } from "../src/git/pull-request.js";
import { answers, asked, capture, commit, ghWith, git, isolate, programs, ran, repo, tmp, write } from "./support.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig()));
vi.mock("@inquirer/prompts", async () => (await import("./support.js")).fakePrompts());
isolate();

const URL = "https://github.com/o/r/pull/1";
let root: string;
let origin: string;
let io: ReturnType<typeof capture>;

function branch(name: string, ...messages: string[]) {
  git(root, "checkout", "-q", "-b", name, "main");
  messages.forEach((m, i) => (write(root, { [`f${i}`]: m }), commit(root, m)));
  git(root, "checkout", "-q", "main");
}
const pushed = () => git(origin, "for-each-ref", "--format=%(refname:lstrip=2)", "refs/heads").split("\n");
const ghArgs = () => ran.filter((r) => r.cmd === "gh" && r.args[1] !== "list").at(-1)!.args;
const arg = (name: string) => ghArgs()[ghArgs().indexOf(name) + 1];

beforeEach(() => {
  vi.restoreAllMocks();
  io = capture();
  programs.clear();
  programs.set("gh", ghWith(URL));
  ran.length = answers.length = asked.length = 0;
  root = repo();
  origin = tmp();
  git(origin, "init", "-q", "--bare", "-b", "main");
  git(root, "remote", "add", "origin", origin);
  git(root, "push", "-q", "origin", "main");
});

describe("levi pr", () => {
  it("pushes levi's branch and opens a draft with a short description", async () => {
    branch("levi/fix-1", "fix(security): a", "fix(security): b");
    expect(await pr(root, undefined, { yes: true })).toBe(0);
    expect(pushed()).toEqual(["levi/fix-1", "main"]);
    expect(ghArgs()).toContain("--draft");
    expect([arg("--base"), arg("--head"), arg("--title")]).toEqual(["main", "levi/fix-1", "fix(security): a (+1 more)"]);
    expect(arg("--body")).toContain("**2 commits**, 2 files changed, 2 insertions(+)\n\n## Commits\n\n- `fix(security): a`\n- `fix(security): b`");
    expect(io.err()).toContain(`draft PR: ${URL}`);
  });

  it("asks first, and pushes nothing on no or without a terminal", async () => {
    branch("levi/fix-1", "a");
    answers.push(false);
    expect(await pr(root, undefined, {}, true)).toBe(0);
    expect(asked[0]).toContain("Push levi/fix-1");
    await expect(pr(root, undefined, {}, false)).rejects.toThrow("add --yes");
    expect(pushed()).toEqual(["main"]);
    expect(ran.some((r) => r.cmd === "gh" && r.args[1] !== "list")).toBe(false);
  });

  it("chooses the current branch, asks between several, and does not guess", async () => {
    await expect(pr(root, undefined, { yes: true })).rejects.toThrow('no branch starts with "levi/"');
    branch("levi/a", "a");
    branch("levi/b", "b");
    await expect(pr(root, undefined, { yes: true }, false)).rejects.toThrow("several branches");
    answers.push("levi/b");
    await pr(root, undefined, { yes: true }, true);
    expect(pushed()).toEqual(["levi/b", "main"]);
    git(root, "checkout", "-q", "levi/a");
    await pr(root, undefined, { yes: true }, false);
    expect(pushed()).toContain("levi/a");
  });

  it("refuses the target branch, an empty branch and names that are not branches", async () => {
    branch("levi/empty");
    branch("levi/a", "a");
    await expect(pr(root, "main", { yes: true })).rejects.toThrow("the branch to merge into");
    await expect(pr(root, "levi/empty", { yes: true })).rejects.toThrow("has no commits");
    await expect(pr(root, "--mirror", { yes: true })).rejects.toThrow("no local branch");
    for (const base of ["--upload-pack=x", "main:refs/heads/x", "a..b"]) await expect(pr(root, "levi/a", { yes: true, base })).rejects.toThrow("is not a branch name");
    await expect(pr(root, "levi/a", { yes: true, base: "gone" })).rejects.toThrow();
    expect(pushed()).toEqual(["main"]);
  });

  it("needs gh, and copes with a pull request opened in the meantime", async () => {
    branch("levi/a", "a");
    programs.set("gh", (a) => (a[1] === "list" ? "[]" : { exitCode: 1, stderr: `a pull request for branch "levi/a" into branch "main" already exists:\n${URL}` }));
    expect(await pr(root, undefined, { yes: true })).toBe(0);
    expect(io.err()).toContain(URL);
    programs.clear();
    await expect(pr(root, undefined, { yes: true })).rejects.toThrow("gh is not installed");
  });
});

describe("pull request description", () => {
  it("shows outside text as code and stays short", async () => {
    branch("levi/a", "x` @team <img src=x> closes #1 `", ...Array.from({ length: 24 }, (_, i) => `c${i}`));
    const body = await prBody(root, "main", "levi/a", ["Tests pass."]);
    expect(body).toContain("- `x  @team <img src=x> closes #1`");
    expect(body).toContain("- and 5 more\n\n## How it was checked\n\nTests pass.");
    expect(body.split("\n").length).toBeLessThan(35);
  });

  const FIX =
    "fix(security): SQL injection\n\nlevi-hunt at src/db.ts:12\nlevi-finding: fp-1\n\nThe query uses `$1` now. Closes #4, thanks @team <b>\n\nRegression test (fails without this patch, passes with it): test/db.test.ts\n\nlevi-version: 0.2.0\nlevi-agent: codex";
  const finding = {
    fingerprint: "fp-1",
    title: "SQL injection in search",
    severity: "high",
    cwe: ["CWE-89", "x](http://evil)"],
    message: "The name goes into the query. How: send ' OR 1=1",
  } as unknown as LedgerEntry;

  it("gives the CVSS of the problem, without what it says about the systems of the owner", async () => {
    branch("levi/a", FIX);
    const cvss = { vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/CR:H/MAV:A", score: 8.8, base: 9.8, source: "verifier" as const, why: ["reached only from inside"] };
    const body = await prBody(root, "main", "levi/a", [], [{ ...finding, cvss }]);
    expect(body).toContain("Severity: **high** · CVSS 9.8 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`) · [CWE-89]");
    expect(body).not.toMatch(/MAV|8\.8|inside/);
  });

  it("explains each fix: problem, place, change and test, without the attack", async () => {
    branch("levi/a", FIX, "deps: bump lodash from 4.17.20 to 4.17.21\n\nReason: GHSA-1 | x\nGate: ok", "docs: mine\n\nprivate words");
    const body = await prBody(root, "main", "levi/a", ["Tests pass."], [finding, { ...finding, fingerprint: "fp-2", title: "STILL OPEN" }]);
    expect(body).toContain("Fixes 1 security problem and 1 dependency update. **3 commits**");
    expect(body).toContain("### 1. SQL injection in search\n\nSeverity: **high** · [CWE-89](https://cwe.mitre.org/data/definitions/89.html) · `src/db.ts:12`");
    expect(body).toContain("**What was wrong.** The name goes into the query.\n\n**How it is fixed.** The query uses `$1` now.");
    expect(body).toContain("**Test.** Added `test/db.test.ts`. levi ran it twice: it fails without this fix and passes with it.");
    expect(body).toContain("| `lodash` | `4.17.20` | `4.17.21` | GHSA-1 \\| x |");
    expect(body).toContain("## Other commits\n\n- `docs: mine`\n");
    for (const no of ["OR 1=1", "STILL OPEN", "private words", "evil", "#4", "@team", "<b>", "levi-agent"]) expect(body, no).not.toContain(no);
  });

  it("is written for a reader who does not know the code", async () => {
    const explain = explained(
      "Impact: Anyone could\nread it. @team\nProblem: The name was trusted.\nIgnore: this\nFix: The name is checked.\nBehaviour: Nothing changes for normal use.\nNot covered: Nothing known.\nCheck by hand: Search for a name.",
    );
    expect(explain.split("\n\n").map((l) => l.split(":")[0])).toEqual(["Problem", "Impact", "Fix", "Behaviour", "Not covered", "Check by hand"]);
    const head = "fix(security): SQL injection\n\nlevi-hunt at src/db.ts:12\nlevi-finding: fp-1\n\n";
    branch(
      "levi/a",
      `${head}${explain}\n\nDetails: Uses \`$1\`.\n\nRegression test (fails without this patch, passes with it): test/a.test.mjs\nThe query never holds the name.\nRun it: node --test test/a.test.mjs`,
    );
    const body = await prBody(root, "main", "levi/a", [], [finding]);
    const order = [
      "**What was wrong.** The name was trusted.",
      "**What it could lead to.** Anyone could read it.",
      "**How it is fixed.** The name is checked.",
      "**What changes in normal use.**",
      "**Test.** Added `test/a.test.mjs`",
      "It checks: The query never holds the name.",
      "Run it: `node --test test/a.test.mjs`",
      "**Check it by hand.** Search for a name.",
      "<details>",
      "Finding: The name goes into the query.",
      "Change: Uses `$1`.",
      "</details>",
    ];
    const at = order.map((o) => body.indexOf(o));
    expect(at, body).toEqual([...at].sort((a, b) => a - b));
    expect(at).not.toContain(-1);
    expect(body).not.toMatch(/@team|What it does not cover|OR 1=1/);
  });

  it("says plainly when no test proves a fix, and cuts between sentences", async () => {
    branch("levi/a", "fix(security): x\n\nr at a.js:1\nlevi-finding: fp-1\n\nDone.\n\nRegression test: none — it needs a browser");
    const body = await prBody(root, "main", "levi/a", [], [{ ...finding, message: `${"A sentence here. ".repeat(80)}` }]);
    expect(body).toContain("**No automated test proves this fix.** Reason: it needs a browser");
    expect(body).toMatch(/\*\*What was wrong\.\*\* (A sentence here\. ?)+\n/);
  });

  it("works without the ledger, and leaves out keys and paths of this computer", async () => {
    branch("levi/a", FIX.replace("The query", `Key AKIA${"A".repeat(16)} in ${process.env.HOME}/x. The query`));
    const body = await prBody(root, "main", "levi/a");
    expect(body).toContain("### 1. SQL injection\n");
    expect(body).not.toContain("AKIAAAAA");
    expect(body).not.toContain(`${process.env.HOME}/x`);
  });

  describe("a pull request that is there already", () => {
    const owner = () => ({ headRepositoryOwner: { login: origin.split("/").at(-2) } });
    const tip = () => git(root, "rev-parse", "levi/a");
    const on = (...pulls: Array<Record<string, unknown>>) =>
      programs.set(
        "gh",
        ghWith(
          URL,
          pulls.map((p) => ({ headRefName: "levi/a", ...owner(), ...p })),
        ),
      );
    const wrote = () => ran.filter((r) => (r.cmd === "git" && r.args[0] === "push") || (r.cmd === "gh" && r.args[1] !== "list")).map((r) => r.args[1]);
    beforeEach(() => (branch("levi/a", FIX), (ran.length = 0)));

    it("is not touched when it has every commit", async () => {
      on({ headRefOid: tip() });
      expect(await pr(root, undefined, { yes: true })).toBe(0);
      expect(io.err()).toContain("already open, with every commit");
      expect(wrote()).toEqual([]);
    });

    it("gets new commits, and only levi's part of the description changes", async () => {
      on({ body: `Mine.\n${block("old", [])}\nAlso mine.` });
      expect(await pr(root, undefined, { yes: true })).toBe(0);
      expect(wrote()).toEqual(["-u", "edit"]);
      expect(arg("--body")).toMatch(/^Mine\.\n<!-- levi:start -->\n[\s\S]*What this fixes[\s\S]*<!-- levi:end -->\nAlso mine\.$/);
      expect(arg("--body")).not.toContain("old");
      ran.length = 0;
      on({ body: "Written by a person" });
      await pr(root, undefined, { yes: true });
      expect(wrote()).toEqual(["-u"]);
    });

    it("is not opened again after it was closed or merged, unless you say so", async () => {
      on({ state: "CLOSED" });
      await expect(pr(root, undefined, { yes: true })).rejects.toThrow("closed without merging");
      on({ state: "MERGED", headRefOid: tip() });
      expect(await pr(root, undefined, { yes: true })).toBe(0);
      expect(wrote()).toEqual([]);
      on({ state: "CLOSED" });
      expect(await pr(root, undefined, { yes: true, new: true })).toBe(0);
      expect(wrote()).toEqual(["-u", "create"]);
    });

    it("does not count when it comes from a stranger's fork, and nothing is pushed when GitHub cannot be asked", async () => {
      on({ headRefOid: tip(), headRepositoryOwner: { login: "stranger" }, body: block("x", [idOf("fp-1")]) });
      expect((await inOpenPulls(root)).size).toBe(0);
      expect(await pr(root, undefined, { yes: true })).toBe(0);
      expect(wrote()).toEqual(["-u", "create"]);
      ran.length = 0;
      for (const reply of ["rubbish", { exitCode: 1, stderr: "HTTP 502" }]) {
        programs.set("gh", () => reply);
        await expect(pr(root, undefined, { yes: true })).rejects.toThrow("cannot ask GitHub");
      }
      expect(wrote()).toEqual([]);
    });
  });

  describe("another pull request that is open for the same", () => {
    const HARDEN = "build: harden package manager settings\n\n- x";
    const other = (o: object = {}) => ({
      headRefName: "levi/old",
      headRepositoryOwner: { login: origin.split("/").at(-2) },
      headRefOid: at("levi/old"),
      body: block("## How it was checked\n\nOld check.", []),
      ...o,
    });
    const at = (b: string) => git(origin, "rev-parse", `refs/heads/${b}`);
    const calls = () => ran.filter((r) => (r.cmd === "git" && r.args[0] === "push") || (r.cmd === "gh" && r.args[1] !== "list")).map((r) => r.args.slice(0, 3).join(" "));
    /** A branch with these commits: [message, files]. `by`: who wrote them. */
    function make(name: string, list: Array<[string, Record<string, string>]>, by = "levi@localhost") {
      git(root, "checkout", "-q", "-b", name, "main");
      for (const [m, files] of list) {
        write(root, files);
        git(root, "add", "-A");
        git(root, "-c", "user.name=x", "-c", `user.email=${by}`, "commit", "-q", "-m", m);
      }
      git(root, "checkout", "-q", "main");
    }
    function open(list: Array<[string, Record<string, string>]>, by?: string) {
      make("levi/old", list, by);
      git(root, "push", "-q", "origin", "levi/old");
      git(root, "branch", "-D", "levi/old");
      programs.set("gh", ghWith(URL, [other()]));
      ran.length = 0;
    }

    it("is updated: the new version takes over, without force and with the old commits kept", async () => {
      open([[FIX, { a: "first try" }]]);
      const before = at("levi/old");
      make("levi/new", [
        [FIX, { a: "second try" }],
        [HARDEN, { rc: "1" }],
      ]);
      ran.length = 0;
      answers.push(true);
      expect(await pr(root, "levi/new", {}, true)).toBe(0);
      expect(asked[0]).toContain("update https://github.com/o/r/pull/1?");
      expect(pushed()).toEqual(["levi/old", "main"]); // no second branch
      expect(calls().map((c) => c.split(" ").slice(0, 2).join(" "))).toEqual(["push origin", "pr edit"]);
      expect(git(origin, "show", "levi/old:a")).toBe("second try");
      git(origin, "merge-base", "--is-ancestor", before, "levi/old");
      expect(arg("--body")).toContain("## What this fixes");
      expect(arg("--body").match(/^### /gm)).toHaveLength(1);

      // Again: nothing to do.
      programs.set("gh", ghWith(URL, [other()]));
      ran.length = 0;
      expect(await pr(root, "levi/new", { yes: true })).toBe(0);
      expect(calls()).toEqual([]);
      expect(io.err()).toContain("already open, with all of this");
    });

    it("keeps its other fixes and the commits of people, by a merge", async () => {
      open(
        [
          ["fix(security): other\n\nr at z.js:1\nlevi-finding: fp-9\n\nOther change.", { z: "z" }],
          [FIX, { a: "same" }],
          ["my own words", { mine: "1" }],
        ],
        "person@example.com",
      );
      make("levi/new", [
        [FIX, { a: "same" }],
        [HARDEN, { rc: "1" }],
      ]);
      expect(await pr(root, "levi/new", { yes: true })).toBe(0);
      expect(git(origin, "ls-tree", "--name-only", "levi/old").split("\n")).toEqual(expect.arrayContaining(["a", "mine", "rc", "z"]));
      for (const x of ["Other change.", "The combination was not tested", "Old check.", "`my own words`"]) expect(arg("--body")).toContain(x);
      expect(arg("--body").match(/^### /gm)).toHaveLength(2);
    });

    it("is left alone when it has all of it, also when levi only changed settings", async () => {
      open([
        [HARDEN, { rc: "1" }],
        [FIX, { a: "x" }],
      ]);
      make("levi/new", [[HARDEN, { rc: "1" }]]);
      ran.length = 0;
      const url = await openDraftPr(root, { branch: "levi/new", title: "t", body: "b", since: "main" });
      expect([url, calls()]).toEqual([`${"https://github.com/o/r"}/pull/1`, []]);
      expect(await sharedAs(root, "levi/new", git(root, "rev-parse", "levi/new"))).toBe(url);
      expect(await sharedAs(root, "levi/new", at("main"))).toBeNull();
    });

    it("stops at a conflict with somebody's work, and opens a second one only with --new", async () => {
      open([[FIX, { a: "theirs" }]], "person@example.com");
      make("levi/new", [[FIX, { a: "ours" }]]);
      ran.length = 0;
      await expect(pr(root, "levi/new", { yes: true })).rejects.toThrow("cannot be combined without a person");
      expect([calls(), git(origin, "show", "levi/old:a")]).toEqual([[], "theirs"]);
      expect(await pr(root, "levi/new", { yes: true, new: true })).toBe(0);
      expect(arg("--body")).toContain("## Overlap");
      expect(pushed()).toContain("levi/new");
    });

    it("is not touched when it goes into another branch or fixes something else", async () => {
      open([[FIX, { a: "1" }]]);
      git(root, "push", "-q", "origin", "main:refs/heads/develop");
      programs.set("gh", ghWith(URL, [other({ baseRefName: "develop" })]));
      make("levi/new", [[FIX, { a: "2" }]]);
      await expect(pr(root, "levi/new", { yes: true })).rejects.toThrow("Add --new");
      make("levi/else", [[HARDEN, { rc: "1" }]]);
      expect(await pr(root, "levi/else", { yes: true })).toBe(0);
      expect([git(origin, "show", "levi/old:a"), pushed().includes("levi/else")]).toEqual(["1", true]);
    });
  });
});
