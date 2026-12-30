import { mkdirSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ciFixFor } from "../src/ci/fixers.js";
import { runScan } from "../src/commands/scan.js";
import { fixableFindings } from "../src/commands/fix.js";
import { Config, type Finding } from "../src/config/schema.js";
import { agentsBlock, renderSecurityContext } from "../src/context/pack.js";
import { applyUpdate } from "../src/deps/apply.js";
import { analyzeCi } from "../src/detect/cicd.js";
import { fetchKev, findingCves, KEV_URL, markKnownExploited } from "../src/knowledge/kev.js";
import { ledgerReport } from "../src/report/markdown.js";
import { scanRepo } from "../src/scanners/run.js";
import { capture, commit, finding, git, isolate, levi, osvJson, programs, ran, repo, stubFetch, tmp, write } from "./support.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig()));
isolate();

const off = { sast: "off", secrets: false, sca: false, trivy: false, ci: false, agentTooling: false, appChecks: false, modelFiles: false, eol: false } as const;
let io: ReturnType<typeof capture>;
beforeEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  io = capture();
  programs.clear();
  ran.length = 0;
});

describe("commands in the generated context", () => {
  it("exist in the CLI", () => {
    const state = levi(repo());
    const text = `${agentsBlock(state.project(), null)}\n${renderSecurityContext(state.project(), null, null)}`;
    const cli = readFileSync(path.join(import.meta.dirname, "../src/cli.ts"), "utf8");
    // The two levels as cli.ts declares them.
    const top = new Set([...cli.matchAll(/(?:^program|^const \w+ = program)\s*\n?\s*\.command\("(\w+)"\)/gm)].map((m) => m[1]!));
    const sub = new Set([...cli.matchAll(/^deps\s*\n\s*\.command\("(\w+)"\)/gm)].map((m) => m[1]!));
    expect([...top]).toEqual(expect.arrayContaining(["scan", "deps", "secure"]));
    const used = [...text.matchAll(/(?:^|`)levi ([a-z]+)(?: ([a-z]+)\b(?!:))?/gm)];
    expect(used.length).toBeGreaterThan(4);
    for (const [all, a, b] of used) {
      expect(top, all).toContain(a);
      if (a === "deps" && b) expect(sub, all).toContain(b);
    }
    expect(text).toContain("levi deps check");
  });
});

describe("secrets in git history", () => {
  const sha = "a".repeat(40);
  const leak = (o: object = {}) => ({ RuleID: "aws", File: ".env", Commit: sha, Date: "2026-01-02T03:04:05Z", Secret: "hunter2", Match: "k=hunter2", Author: "Jo", Email: "jo@example.com", ...o });
  const gitleaks = (leaks: unknown, old = false) =>
    programs.set("gitleaks", (a) => {
      if (old && a[0] === "git") return { exitCode: 1, stderr: 'unknown command "git" for "gitleaks"' };
      writeFileSync(a[a.indexOf("--report-path") + 1]!, typeof leaks === "string" ? leaks : JSON.stringify(leaks));
      return "";
    });
  const project = () => {
    const root = repo({ ".gitignore": ".env\n.levi/\n", "a.js": "x\n" });
    write(root, { ".env": "k=hunter2\n" }); // committed once, ignored now
    return root;
  };

  it("reports an ignored .env, stays open after an ordinary scan, and never prints the value", async () => {
    const root = project();
    const state = levi(root, { scanners: off });
    gitleaks([leak(), leak({ StartLine: 9 }), leak({ File: "old.js" })], true);
    await runScan(root, { minSeverity: "medium", verify: false, history: true });
    const open = () => state.ledger().findings.filter((f) => f.status === "open");
    expect(
      open()
        .map((f) => f.title)
        .sort(),
    ).toEqual([`Secret in git history: .env @ ${sha.slice(0, 10)}`, `Secret in git history: old.js @ ${sha.slice(0, 10)}`]);
    const call = ran.filter((r) => r.cmd === "gitleaks").at(-1)!.args;
    expect(call[0]).toBe("detect");
    expect(call).toContain("--redact");
    expect(call).not.toContain("--no-git");
    expect(fixableFindings(open())).toEqual([]); // nothing in the working tree to patch
    expect(ledgerReport(state.ledger(), "r")).toContain("`git history`");

    await runScan(root, { minSeverity: "medium", verify: false });
    expect(open()).toHaveLength(2);
    expect(JSON.stringify(state.ledger()) + io.out() + io.err()).not.toMatch(/hunter2|jo@example/);

    gitleaks([]);
    await runScan(root, { minSeverity: "medium", verify: false, history: true });
    expect(open()).toHaveLength(0);
  });

  it("does not take a failed or partial check for a clean one", async () => {
    const root = project();
    const scan = (r = root) => scanRepo(r, Config.parse({ scanners: off }), tmp(), { history: true });
    expect((await scan()).skipped[0]!.reason).toBe("gitleaks not on PATH");
    for (const bad of ["", "{oops", '{"a":1}']) {
      gitleaks(bad);
      const r = await scan();
      if (bad) expect([r.completeTools, r.skipped.length]).toEqual([[], 1]);
    }
    programs.set("gitleaks", () => ({ exitCode: 2 }));
    expect((await scan()).completeTools).toEqual([]);

    write(root, { "a.js": "y\n" });
    commit(root, "second");
    const clone = path.join(tmp(), "c");
    git(root, "clone", "-q", "--depth", "1", `file://${root}`, clone);
    gitleaks([leak()]);
    const r = await scan(clone);
    expect([r.findings.length, r.completeTools, r.skipped[0]!.reason]).toEqual([1, [], expect.stringContaining("shallow clone")]);
  });

  it("cleans up hostile file names", async () => {
    gitleaks([leak({ File: "a`\n# x", Commit: "--evil" })]);
    const r = await scanRepo(project(), Config.parse({ scanners: off }), tmp(), { history: true });
    expect(r.findings[0]!.title).toBe("Secret in git history: a  # x @ unknown");
  });
});

describe("known-exploited vulnerabilities", () => {
  const dep = (o: Partial<Finding> = {}): Finding => ({
    ...finding({
      tool: "osv-scanner",
      ruleId: "GHSA-x",
      message: "GHSA-x, CVE-2021-44228 (npm)",
      packageName: "a",
      packageVersion: "1",
      severity: "low",
      scannerSeverity: "low",
      file: "package-lock.json",
    }),
    ...o,
  });
  const list = { vulnerabilities: [{ cveID: "CVE-2021-44228" }, null, { cveID: 7 }] };

  it("matches aliases, but not a CVE that a code finding only mentions", async () => {
    expect(findingCves(dep())).toEqual(["CVE-2021-44228"]);
    expect(findingCves(dep({ packageName: undefined }))).toEqual([]);
    expect(findingCves(dep({ packageName: undefined, ruleId: "CVE-2021-44228" }))).toEqual(["CVE-2021-44228"]);
    const urls = stubFetch([[/cisa\.gov/, list]]);
    const f = [dep(), dep({ message: "CVE-2020-11111" }), dep({ message: "none" })];
    expect(await markKnownExploited(f, tmp())).toEqual({});
    expect(f.map((x) => x.knownExploited)).toEqual([true, false, undefined]);
    expect(urls).toEqual([KEV_URL]); // nothing about the project is sent
    urls.length = 0;
    await markKnownExploited([dep({ message: "none" })], tmp());
    expect(urls).toEqual([]);
  });

  it("uses an old copy when offline, and refuses a broken list", async () => {
    const dir = tmp();
    stubFetch([]);
    expect(await fetchKev(dir)).toBeNull();
    for (const bad of [500, "<html>", {}, { vulnerabilities: [] }, { vulnerabilities: "x" }]) {
      stubFetch([[/cisa/, bad]]);
      expect(await fetchKev(dir)).toBeNull();
    }
    stubFetch([[/cisa/, list]]);
    const day = 86_400_000;
    await fetchKev(dir, fetch, Date.now() - 2 * day);
    stubFetch([]);
    const f = [dep(), dep({ message: "CVE-2020-11111" })];
    expect((await markKnownExploited(f, dir)).note).toContain("used the copy of");
    expect(f.map((x) => x.knownExploited)).toEqual([true, undefined]);
    writeFileSync(path.join(dir, "cisa-kev.json"), "{oops");
    expect(await fetchKev(dir)).toBeNull();
  });

  it("makes the finding critical with a shorter deadline, and a failed download does not undo that", async () => {
    const root = repo({ "package-lock.json": "{}", ".gitignore": ".levi/\n" });
    const state = levi(root, { scanners: { ...off, sca: true } });
    programs.set("osv-scanner", (a) => (a[0] === "--version" ? "osv-scanner version: 2.1.0" : { exitCode: 1, stdout: osvJson([{ name: "a", version: "1", id: "CVE-2021-44228", severity: "LOW" }]) }));
    const scan = async () => {
      await runScan(root, { minSeverity: "medium", verify: false });
      return state.ledger().findings[0]!;
    };
    stubFetch([]);
    const before = await scan();
    expect([before.severity, before.knownExploited]).toEqual(["low", undefined]);
    expect(io.err()).toContain("skipped known-exploited check");
    stubFetch([[/cisa/, list]]);
    const hit = await scan();
    expect([hit.severity, hit.knownExploited]).toEqual(["critical", true]);
    expect(hit.dueAt! < before.dueAt!).toBe(true);
    expect(ledgerReport(state.ledger(), "r")).toMatch(/Known to be exploited \(CISA\): \*\*1\*\*[\s\S]*critical \(exploited\)/);
    stubFetch([]);
    writeFileSync(path.join(state.workDir, "kev", "cisa-kev.json"), "gone");
    expect((await scan()).severity).toBe("critical");
  });
});

describe("install checks", () => {
  const rules = (files: Record<string, string>, all = false) =>
    analyzeCi(repo(files))
      .findings.filter((f) => all || /no-lockfile|no-hashes|index-confusion|unfrozen|image-unpinned/.test(f.ruleId))
      .map((f) => `${f.ruleId.replace(/^ci\.(packages\.)?/, "")} ${f.file}:${f.line}`)
      .sort();
  const deps = '{"dependencies":{"a":"1"}}';
  const wf = (...run: string[]) => `permissions: {}\njobs:\n  a:\n    steps:\n${run.map((r) => `      - ${r}\n`).join("")}`;

  it("wants a lockfile next to the manifest or above it", () => {
    expect(rules({ "package.json": deps, "sub/package.json": deps, "empty/package.json": "{}", "bad/package.json": "{", "tests/x/package.json": deps })).toEqual([
      "no-lockfile package.json:1",
      "no-lockfile sub/package.json:1",
    ]);
    expect(rules({ "package.json": deps, "pnpm-lock.yaml": "", "packages/a/package.json": deps })).toEqual([]);
    // Ignored, so nobody else has it.
    expect(rules({ "package.json": deps, "package-lock.json": "{}", ".gitignore": "package-lock.json\n" })).toEqual(["no-lockfile package.json:1"]);
    expect(rules({ "pyproject.toml": '[project]\nname = "x"\ndependencies = [\n  "a",\n]\n' })).toEqual(["no-lockfile pyproject.toml:1"]);
    expect(rules({ "pyproject.toml": '[project]\ndependencies = []\n\n[tool.poetry.dependencies]\npython = "^3.12"\n' })).toEqual([]);
    expect(rules({ "Cargo.toml": '[package]\nname = "x"\n\n[dependencies]\nserde = "1"\n', Gemfile: "gem 'rails'\n", "composer.json": '{"require":{"php":"8","ext-json":"*"}}' })).toEqual([
      "no-lockfile Cargo.toml:1",
      "no-lockfile Gemfile:1",
    ]);
  });

  it("wants hashes on Python pins, and does not break them when updating", async () => {
    const hashed = "a==1.0 \\\n    --hash=sha256:00\n";
    expect(rules({ "requirements.txt": "a==1.0\n" })).toEqual(["no-hashes requirements.txt:1"]);
    expect(rules({ "requirements.txt": hashed, "requirements-dev.txt": "a>=1\n" })).toEqual([]);
    const root = repo({ "requirements.txt": hashed, "requirements-dev.txt": "a==1.0\n" });
    const r = await applyUpdate(root, { ecosystem: "pypi", name: "a", version: "2.0", reason: "manual" });
    expect(r).toMatchObject({ applied: false, detail: expect.stringContaining("--generate-hashes") });
    expect(git(root, "status", "--porcelain")).toBe("");
  });

  it("finds confusable package sources without repeating their address", () => {
    const secret = "https://user:tok3n@pypi.corp.example/simple";
    const root = repo({
      "requirements.in": "",
      "requirements.txt": `# --extra-index-url x\n--extra-index-url ${secret}\nb>=1\n`,
      "uv.toml": 'index-strategy = "unsafe-best-match"\n',
      Dockerfile: `FROM scratch\nENV PIP_EXTRA_INDEX_URL=${secret}\n`,
    });
    const found = analyzeCi(root).findings.filter((f) => f.ruleId === "ci.packages.index-confusion");
    expect(found.map((f) => `${f.file}:${f.line}`).sort()).toEqual(["Dockerfile:2", "requirements.txt:2", "uv.toml:1"]);
    expect(JSON.stringify(found)).not.toMatch(/tok3n|corp\.example/);
  });

  it("tells a private registry from a proxy and from a linked tarball", () => {
    const lock = (pk: Record<string, string>) =>
      JSON.stringify({ lockfileVersion: 3, packages: Object.fromEntries(Object.entries(pk).map(([n, resolved]) => [`node_modules/${n}`, { version: "1.0.0", resolved }])) });
    const pub = "https://registry.npmjs.org/a/-/a-1.0.0.tgz";
    const priv = (n: string) => `https://u:tok3n@npm.corp.example/${n}/-/${n}-1.0.0.tgz`;
    const of = (pk: Record<string, string>) => analyzeCi(repo({ "package-lock.json": lock(pk) })).findings.filter((f) => f.ruleId.endsWith("index-confusion"));
    const hit = of({ a: pub, billing: priv("billing"), "@corp/x": priv("x") });
    expect(hit).toHaveLength(1);
    expect(hit[0]!.message).toMatch(/^billing come/);
    expect(JSON.stringify(hit)).not.toContain("tok3n");
    expect(of({ a: priv("a"), b: priv("b") })).toEqual([]);
    expect(of({ a: pub, "@corp/x": priv("x"), t: "https://codeload.github.com/o/t/tar.gz/abc" })).toEqual([]);
  });

  it("finds installs that can change the lockfile", () => {
    const file = ".github/workflows/ci.yml";
    const npm = { "package-lock.json": "{}" };
    const bad = wf("run: npm install", "run: npm ci && npm i --no-audit", "name: npm install", "run: npm install -g pnpm", "run: npm install left-pad", "run: npm ci # npm install");
    expect(rules({ ...npm, [file]: bad })).toEqual([`unfrozen-install ${file}:5`, `unfrozen-install ${file}:6`]);
    expect(rules({ [file]: bad })).toEqual([]); // no npm lockfile to ignore
    const yarn = wf("run: yarn", "run: yarn install", "run: yarn --frozen-lockfile", "run: yarn build", "with: {cache: yarn}", "run: npm install -g yarn");
    expect(rules({ "yarn.lock": "# yarn lockfile v1\n", [file]: yarn })).toEqual([`unfrozen-install ${file}:5`, `unfrozen-install ${file}:6`]);
    expect(rules({ "yarn.lock": "__metadata:\n  version: 8\n", [file]: yarn })).toEqual([]);
    expect(rules({ "uv.lock": "", ".gitlab-ci.yml": "a:\n  script:\n    - uv sync\n    - uv sync --locked\n" })).toEqual(["unfrozen-install .gitlab-ci.yml:3"]);
    expect(rules({ "uv.lock": "", ".gitlab-ci.yml": "variables:\n  UV_FROZEN: 1\na:\n  script:\n    - uv sync\n" })).toEqual([]);
    expect(rules({ ...npm, Dockerfile: "FROM scratch\nRUN npm install\n" })).toEqual(["unfrozen-install Dockerfile:2"]);
  });

  it("keeps them when zizmor replaces the built-in workflow rules", async () => {
    const root = repo({ "package-lock.json": "{}", ".github/workflows/ci.yml": wf("run: npm install", "uses: docker://alpine:3").replace("permissions: {}\n", "") });
    const scan = () => scanRepo(root, Config.parse({ scanners: { ...off, ci: true } }), tmp());
    expect((await scan()).findings.map((f) => f.ruleId)).toEqual(expect.arrayContaining(["ci.unfrozen-install", "ci.gha.image-unpinned"]));
    programs.set("zizmor", () => '{"runs":[{"results":[]}]}');
    const ids = (await scan()).findings.map((f) => f.ruleId);
    // zizmor 1.33 shows a tagged docker:// image only in its auditor persona.
    expect(ids).toEqual(expect.arrayContaining(["ci.unfrozen-install", "ci.gha.image-unpinned"]));
    expect(ids).not.toContain("ci.gha.no-permissions");
    // One without a tag it does report; then levi does not repeat it.
    const file = ".github/workflows/ci.yml";
    const line =
      readFileSync(path.join(root, file), "utf8")
        .split("\n")
        .findIndex((l) => l.includes("docker://")) + 1;
    programs.set("zizmor", () =>
      JSON.stringify({
        runs: [
          {
            results: [
              { ruleId: "zizmor/unpinned-images", level: "error", message: { text: "x" }, locations: [{ physicalLocation: { artifactLocation: { uri: file }, region: { startLine: line } } }] },
            ],
          },
        ],
      }),
    );
    expect((await scan()).findings.map((f) => f.ruleId).filter((r) => r.includes("image"))).toEqual(["zizmor/unpinned-images"]);
  });

  it("wants base images pinned to a digest", () => {
    const d = "0".repeat(64);
    expect(
      rules({
        Dockerfile: `ARG BASE=node:22\nFROM --platform=linux/amd64 node:22 AS build\nFROM $BASE\nFROM build AS final\nFROM scratch\nFROM alpine:3@sha256:${d}\n# FROM x\n`,
        "deploy/api.Dockerfile": "from python:3.13\n",
        "tests/Dockerfile": "FROM x\n",
      }),
    ).toEqual(["image-unpinned Dockerfile:2", "image-unpinned deploy/api.Dockerfile:1"]);
    expect([ciFixFor("ci.image-unpinned"), ciFixFor("ci.gha.image-unpinned"), ciFixFor("ci.gha.unpinned-action")]).toEqual([null, null, "pin-actions"]);
  });

  it("does not follow a link out of the repository", () => {
    const outside = tmp();
    writeFileSync(path.join(outside, "f"), "FROM secret:1\n");
    const root = repo();
    mkdirSync(path.join(root, "d"));
    symlinkSync(path.join(outside, "f"), path.join(root, "d/Dockerfile"));
    commit(root);
    expect(analyzeCi(root).findings).toEqual([]);
  });
});
