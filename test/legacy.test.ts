import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { setTestBackend } from "../src/agents/backend.js";
import { extraProviding } from "../src/detect/stack.js";
import { parseOsvScannerJson } from "../src/scanners/normalize.js";
import { resetAvailability } from "../src/agents/router.js";
import { bumpRuntime, guessEcosystem, resolveTarget, upgradeIn } from "../src/commands/upgrade.js";
import type { Finding, Ledger, LedgerEntry } from "../src/config/schema.js";
import { ProjectState } from "../src/config/state.js";
import { trustValue } from "../src/config/user.js";
import { directDependencies, pickUpdate, registryOutdated } from "../src/deps/outdated.js";
import { type Cycle, cycleFor, detectUsages, eolFinding, eolSeverity, lowestVersion, runEol } from "../src/detect/eol.js";
import { detectWorkspaces, workspaceOf, workspaceTestCommand } from "../src/detect/workspaces.js";
import { createWorktree } from "../src/git/worktree.js";
import { isLinkedWorktree } from "../src/scanners/run.js";
import { failingFindings, markBaseline, mergeScan } from "../src/triage/ledger.js";
import { fakeBackend } from "./fake-backend.js";

const dirs: string[] = [];
const tmp = (p = "levi-legacy-") => {
  const d = mkdtempSync(path.join(os.tmpdir(), p));
  dirs.push(d);
  return d;
};
const put = (root: string, files: Record<string, string>) => {
  for (const [f, t] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(root, f)), { recursive: true });
    writeFileSync(path.join(root, f), t);
  }
};
let prevXdg: string | undefined;
beforeAll(() => {
  prevXdg = process.env.XDG_CONFIG_HOME;
  process.env.XDG_CONFIG_HOME = tmp("levi-xdg-");
});
afterAll(() => {
  if (prevXdg === undefined) delete process.env.XDG_CONFIG_HOME;
  else process.env.XDG_CONFIG_HOME = prevXdg;
  dirs.forEach((d) => rmSync(d, { recursive: true, force: true }));
});

const NODE: Cycle[] = [
  { cycle: "24", eol: "2028-04-30", latest: "24.3.0", lts: true },
  { cycle: "22", eol: "2027-04-30", latest: "22.17.0", lts: true },
  { cycle: "20", eol: "2026-04-30", latest: "20.19.0", lts: true },
  { cycle: "16", eol: "2023-09-11", latest: "16.20.2", lts: true },
];
const NOW = new Date("2026-12-23T00:00:00Z");

describe("baseline", () => {
  const finding = (fp: string): Finding => ({
    fingerprint: fp,
    tool: "t",
    ruleId: "r",
    category: "c",
    title: fp,
    message: "",
    severity: "high",
    scannerSeverity: "high",
    file: "a.ts",
    fixedVersions: [],
    cwe: [],
    owaspTop10: [],
    asvs: [],
    absorbed: [],
  });
  it("fails only on findings that are not baseline, and a regression leaves the baseline", async () => {
    const ledger: Ledger = { version: 1, updatedAt: "", findings: [] };
    const opts = { cfg: (await import("../src/config/schema.js")).Config.parse({}), project: undefined, suppressions: { version: 1 as const, suppressions: [] }, root: tmp(), completeTools: ["t"] };
    await mergeScan(ledger, [finding("a"), finding("b")], opts as never);
    expect(markBaseline(ledger)).toBe(2);
    await mergeScan(ledger, [finding("a"), finding("b"), finding("c")], opts as never);
    const high = () => true;
    expect(failingFindings(ledger, high).map((f) => f.fingerprint)).toEqual(["c"]);
    expect(failingFindings(ledger, high, true)).toHaveLength(3);
    await mergeScan(ledger, [finding("b"), finding("c")], opts as never); // a fixed
    await mergeScan(ledger, [finding("a"), finding("b"), finding("c")], opts as never); // a back
    const a = ledger.findings.find((f) => f.fingerprint === "a") as LedgerEntry;
    expect(a.status).toBe("reopened");
    expect(
      failingFindings(ledger, high)
        .map((f) => f.fingerprint)
        .sort(),
    ).toEqual(["a", "c"]);
  });
});

describe("end-of-life detection", () => {
  it("reads the lowest version a range allows", () => {
    expect(lowestVersion(">=18 <21")).toBe("18");
    expect(lowestVersion("^20.1")).toBe("20.1");
    expect(lowestVersion("lts/*")).toBeNull();
  });

  it("finds runtime and framework declarations", () => {
    const root = tmp();
    put(root, {
      ".nvmrc": "v16.20.0\n",
      "package.json": JSON.stringify({ dependencies: { next: "^12.3.4" } }),
      Dockerfile: "FROM python:3.7-slim\n",
      "go.mod": "module x\n\ngo 1.19\n",
    });
    const u = detectUsages(root);
    expect(u).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ product: "nodejs", version: "16.20.0", file: ".nvmrc" }),
        expect.objectContaining({ product: "nextjs", version: "12.3.4", file: "package.json" }),
        expect.objectContaining({ product: "python", version: "3.7", file: "Dockerfile", line: 1 }),
        expect.objectContaining({ product: "go", version: "1.19", file: "go.mod", line: 3 }),
      ]),
    );
  });

  it("maps versions to cycles and rates support", () => {
    expect(cycleFor("16.20.0", NODE)?.cycle).toBe("16");
    expect(
      cycleFor("3.11.4", [
        { cycle: "3.1", eol: false },
        { cycle: "3.11", eol: false },
      ])?.cycle,
    ).toBe("3.11");
    expect(eolSeverity(NODE[3]!, NOW)).toMatchObject({ severity: "high", ended: true });
    expect(eolSeverity({ cycle: "x", eol: "2027-03-01" }, NOW)).toMatchObject({ severity: "medium", ended: false });
    expect(eolSeverity(NODE[0]!, NOW)).toBeNull();
    const f = eolFinding({ product: "nodejs", label: "Node.js", version: "16.20.0", file: ".nvmrc", line: 1 }, NODE[3]!, NODE, NOW)!;
    expect(f.ruleId).toBe("levi.eol.nodejs");
    expect(f.message).toContain("Upgrade to Node.js 24");
    expect(f.message).toContain("levi upgrade nodejs@24");
  });

  it("caches answers and reports offline as incomplete", async () => {
    const root = tmp();
    put(root, { ".nvmrc": "16\n" });
    const work = tmp();
    let calls = 0;
    const fetcher = (async () => {
      calls++;
      return new Response(JSON.stringify(NODE));
    }) as typeof fetch;
    const r1 = await runEol(root, work, fetcher, NOW);
    expect(r1.tools).toEqual(["levi-eol"]);
    expect(r1.findings.map((f) => f.ruleId)).toEqual(["levi.eol.nodejs"]);
    await runEol(root, work, fetcher, NOW);
    expect(calls).toBe(1);
    const offline = (async () => {
      throw new Error("offline");
    }) as typeof fetch;
    const r2 = await runEol(root, tmp(), offline, NOW);
    expect(r2.tools).toEqual([]);
    expect(r2.note).toMatch(/unavailable for nodejs/);
  });
});

describe("upgrade", () => {
  it("bumps every runtime declaration it knows, and nothing else in CI", () => {
    const root = tmp();
    put(root, {
      ".nvmrc": "16\n",
      "package.json": '{\n  "name": "x",\n  "engines": { "node": ">=16" }\n}\n',
      Dockerfile: "FROM node:16-alpine AS build\nRUN npm ci\n",
      ".github/workflows/ci.yml": "jobs:\n  t:\n    steps:\n      - uses: actions/setup-node@v4\n        with:\n          node-version: 16\n      - run: echo node-version: 16\n",
    });
    const files = bumpRuntime(root, "nodejs", "22");
    expect(files.sort()).toEqual([".github/workflows/ci.yml", ".nvmrc", "Dockerfile", "package.json"]);
    expect(readFileSync(path.join(root, ".nvmrc"), "utf8")).toBe("22\n");
    expect(readFileSync(path.join(root, "package.json"), "utf8")).toContain('"node": ">=22"');
    expect(readFileSync(path.join(root, "Dockerfile"), "utf8")).toContain("FROM node:22-alpine AS build");
    const wf = readFileSync(path.join(root, ".github/workflows/ci.yml"), "utf8");
    expect(wf).toContain("          node-version: 22\n");
    expect(wf).toContain("run: echo node-version: 16"); // only the key, not text that mentions it
  });

  it("resolves targets", async () => {
    const root = tmp();
    put(root, { "pyproject.toml": "[project]\nname='x'\n" });
    expect(guessEcosystem(root)).toBe("pypi");
    expect(await resolveTarget(root, "node@22", tmp())).toMatchObject({ kind: "runtime", product: "nodejs", to: "22" });
    expect(await resolveTarget(root, "requests@2.32.3", tmp())).toMatchObject({ kind: "package", candidate: { ecosystem: "pypi", name: "requests", version: "2.32.3" } });
    expect(await resolveTarget(root, "pkg:npm/express@5.1.0", tmp())).toMatchObject({ kind: "package", candidate: { ecosystem: "npm", name: "express" } });
    await expect(resolveTarget(root, "requests", tmp())).rejects.toThrow(/give the version/);
  });

  afterEach(() => {
    setTestBackend("claude-code", null);
    resetAvailability();
  });

  it("bumps, lets the agent fix what broke, and commits both after review", async () => {
    const root = tmp();
    put(root, {
      ".nvmrc": "16\n",
      "check.js":
        "const v = require('fs').readFileSync('.nvmrc','utf8').trim(); const app = require('fs').readFileSync('app.js','utf8'); process.exit(v === '16' || app.includes('modern') ? 0 : 1);\n",
      "app.js": "legacy();\n",
    });
    const git = (...a: string[]) => execFileSync("git", a, { cwd: root, encoding: "utf8" });
    git("init", "-q", "-b", "main");
    git("config", "user.email", "t@example.com");
    git("config", "user.name", "t");
    git("add", "-A");
    git("commit", "-qm", "init");
    const state = new ProjectState(root);
    state.ensure();
    writeFileSync(path.join(root, ".levi", "config.yaml"), 'version: 1\nfix:\n  testCommand: ["node", "check.js"]\n  retries: 1\n');
    trustValue(root, "fix.testCommand", ["node", "check.js"]);

    const agent = fakeBackend("claude-code", (t) => {
      if (t.role === "upgrade") {
        writeFileSync(path.join(t.ctx.root, "app.js"), "modern();\n");
        return "<status>fixed</status><summary>legacy() became modern()</summary><needs>none</needs>";
      }
      return "REVIEW: ACCEPT\nREASON: only the renamed call";
    });
    setTestBackend("claude-code", agent);
    const wt = await createWorktree(root, state.workDir, "levi/upgrade-test", undefined);
    const r = await upgradeIn(state, wt, { kind: "runtime", product: "nodejs", label: "Node.js", to: "22" }, { backend: "claude-code" });
    expect(r).toMatchObject({ outcome: "committed", commits: 2 });
    expect(agent.calls.map((c) => c.role)).toEqual(["upgrade", "review"]);
    // Worktrees sit under the git-ignored .levi/.work: scanners that read .gitignore must know.
    expect(isLinkedWorktree(wt.path)).toBe(true);
    expect(isLinkedWorktree(root)).toBe(false);
    expect(git("log", "--format=%s", "levi/upgrade-test")).toMatch(/^fix: adapt code to Node.js \? → 22\nbuild: upgrade Node.js \? → 22\ninit/);
  });
});

describe("outdated checks without local tools", () => {
  it("reads direct dependencies from manifests", () => {
    const root = tmp();
    put(root, {
      "requirements.txt": "# deps\nDjango==3.2.1\nrequests[socks]>=2\n-r other.txt\n",
      "Cargo.toml": '[package]\nname = "x"\n\n[dependencies]\nserde = "1"\ntokio = { version = "1" }\n\n[dev-dependencies]\ninsta = "1"\n',
      Gemfile: "source 'https://rubygems.org'\ngem 'rails', '~> 6.1'\n",
      "composer.json": JSON.stringify({ require: { php: ">=7.4", "laravel/framework": "^8.0" } }),
    });
    const d = directDependencies(root);
    expect([...d.pypi!]).toEqual([
      ["django", "3.2.1"],
      ["requests", undefined],
    ]);
    expect([...d.cargo!.keys()]).toEqual(["serde", "tokio", "insta"]);
    expect([...d.rubygems!.keys()]).toEqual(["rails"]);
    expect([...d.packagist!.keys()]).toEqual(["laravel/framework"]);
  });

  it("picks the newest stable update, in the same line unless --latest", () => {
    const av = ["3.2.1", "3.2.25", "4.2.0", "5.1.0", "5.2a1"];
    expect(pickUpdate("3.2.1", av, false)).toBe("3.2.25");
    expect(pickUpdate("3.2.1", av, true)).toBe("5.1.0");
    expect(pickUpdate("0.3.1", ["0.3.9", "0.4.0"], false)).toBe("0.3.9");
    expect(pickUpdate("5.1.0", av, true)).toBeUndefined();
  });

  it("asks the registries", async () => {
    const root = tmp();
    put(root, { "requirements.txt": "django==3.2.1\n", Gemfile: "gem 'rails'\n", "Gemfile.lock": "GEM\n  specs:\n    rails (6.1.7)\n\nPLATFORMS\n  ruby\n" });
    const urls: string[] = [];
    const fetcher = (async (u: string) => {
      urls.push(String(u));
      if (String(u).includes("pypi.org")) return new Response(JSON.stringify({ releases: { "3.2.1": [{}], "3.2.25": [{}], "5.1.0": [{}], "9.9.9": [{ yanked: true }] } }));
      return new Response(JSON.stringify([{ number: "6.1.7.10" }, { number: "7.2.2" }, { number: "8.0.0.rc1", prerelease: true }]));
    }) as typeof fetch;
    const { candidates } = await registryOutdated(root, true, fetcher);
    expect(candidates).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ ecosystem: "pypi", name: "django", from: "3.2.1", version: "5.1.0" }),
        expect.objectContaining({ ecosystem: "rubygems", name: "rails", from: "6.1.7", version: "7.2.2" }),
      ]),
    );
    expect(urls.every((u) => !u.includes(root))).toBe(true);
  });
});

describe("monorepo workspaces", () => {
  it("detects pnpm, go.work and cargo workspaces with per-package test commands", () => {
    const root = tmp();
    put(root, {
      "pnpm-workspace.yaml": "packages:\n  - 'packages/*'\n  - apps/web # the site\n",
      "packages/api/package.json": JSON.stringify({ name: "@x/api", scripts: { test: "vitest run" } }),
      "packages/ui/package.json": JSON.stringify({ name: "@x/ui", scripts: { test: 'echo "Error: no test specified"' } }),
      "apps/web/package.json": JSON.stringify({ name: "web", scripts: { test: "jest" } }),
      "go.work": "go 1.22\n\nuse (\n\t./svc/auth\n)\n",
      "svc/auth/go.mod": "module auth\n",
      "Cargo.toml": '[workspace]\nmembers = ["crates/*"]\n',
      "crates/core/Cargo.toml": '[package]\nname = "x-core"\n',
    });
    const ws = detectWorkspaces(root);
    expect(ws.map((w) => w.dir)).toEqual(["apps/web", "packages/api", "packages/ui", "svc/auth", "crates/core"]);
    const api = workspaceOf(ws, "packages/api/src/db.ts")!;
    expect(workspaceTestCommand(api, ["pnpm"])).toEqual(["pnpm", "--filter", "./packages/api", "test"]);
    expect(workspaceTestCommand(workspaceOf(ws, "packages/ui/x.ts")!, ["pnpm"])).toBeNull();
    expect(workspaceTestCommand(workspaceOf(ws, "svc/auth/h.go")!, [])).toEqual(["go", "test", "./svc/auth/..."]);
    expect(workspaceTestCommand(workspaceOf(ws, "crates/core/src/lib.rs")!, [])).toEqual(["cargo", "test", "-p", "x-core"]);
    expect(workspaceOf(ws, "README.md")).toBeNull();
  });
});

describe("found by running on a real project", () => {
  it("never offers a commit hash as a fixed version", () => {
    const json = {
      results: [
        {
          source: { path: "/repo/uv.lock" },
          packages: [
            {
              package: { name: "orjson", version: "3.13.0" },
              vulnerabilities: [
                {
                  id: "GHSA-x",
                  affected: [
                    {
                      package: { name: "orjson" },
                      ranges: [
                        { type: "GIT", events: [{ fixed: "506b3fa44aee9c6e2eb09255270a7d40a5fd5e45" }] },
                        { type: "ECOSYSTEM", events: [{ fixed: "3.14.0" }] },
                      ],
                    },
                  ],
                },
              ],
            },
          ],
        },
      ],
    };
    expect(parseOsvScannerJson(json as never, "/repo")[0]!.fixedVersions).toEqual(["3.14.0"]);
  });

  it("installs the extra that provides pytest for uv projects", () => {
    const toml = '[project]\nname = "x"\n\n[project.optional-dependencies]\ndocs = ["mkdocs"]\ndev = [\n  "pytest-asyncio>=0.23",\n  "pytest>=8",\n]\n\n[tool.uv]\n';
    expect(extraProviding(toml, "pytest")).toBe("dev");
    expect(extraProviding('[project.optional-dependencies]\nasync = ["pytest-asyncio"]\n', "pytest")).toBeNull();
    expect(extraProviding('[dependency-groups]\ndev = ["pytest"]\n', "pytest")).toBeNull();
  });
});
