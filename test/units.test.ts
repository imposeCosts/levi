import { existsSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { declaredRuntimes, gatherRunInfo, gitPosition, platformName, turnBudget, withRunContext } from "../src/agents/context.js";
import { extractJson } from "../src/agents/parse.js";
import { runContext } from "../src/agents/prompts.js";
import { backendFor, backendsFor, candidates, routingTable } from "../src/agents/router.js";
import { Config, DepPolicy, type LedgerEntry, type PriorReport, ProjectFacts, ThreatModel } from "../src/config/schema.js";
import { ProjectState } from "../src/config/state.js";
import { effectiveConfig } from "../src/config/user.js";
import { agentsBlock, mermaidDataFlow, renderSecurityContext, writeContextPack } from "../src/context/pack.js";
import { top10Label, asvsLabel, mapOwasp, normalizeCwe, normalizeTop10 } from "../src/owasp/mapping.js";
import { buildContext, finalizePlan, planPrompt, type PlanInput, renderPlan, shortFingerprint } from "../src/plan/plan.js";
import { renderThreatModel } from "../src/report/threat-model-md.js";
import { guessKind, ingestReport, normalizeSeverity as reportSeverity, normalizeStatus, parseCsv, parseCsvReport, parseSarifReport, priorFindingsDigest } from "../src/reports/ingest.js";
import { dedupe, fingerprint, normalizeSeverity, parseOsvScannerJson, parseSarif } from "../src/scanners/normalize.js";
import { writeRegressionTest } from "../src/testgen/writer.js";
import { isSuppressed, markBaseline, mergeScan, ownerHint, rerate, weighSeverity } from "../src/triage/ledger.js";
import { copyVisibleTree, ignoredPaths, isIgnored, materializeVisible, unignoredDependencyDirs, untrackedDependencies, visibleFiles } from "../src/util/gitignore.js";
import { clip } from "../src/util/untrusted.js";
import { agents } from "./agents.js";
import { fakeBackend } from "./fake-backend.js";
import { answers, asked, capture, commit, finding, git, isolate, levi, programs, repo, setTty, tmp, write } from "./support.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig()));
vi.mock("@inquirer/prompts", async () => (await import("./support.js")).fakePrompts());
isolate();

let io: ReturnType<typeof capture>;
beforeEach(() => {
  vi.restoreAllMocks();
  io = capture();
  programs.clear();
  answers.length = asked.length = 0;
  setTty(false);
});

describe("running programs", async () => {
  const exec = await vi.importActual<typeof import("../src/util/exec.js")>("../src/util/exec.js");

  it("streams whole lines and survives a broken handler", async () => {
    const lines: string[] = [];
    const r = await exec.run("node", ["-e", "process.stdout.write('a\\n\\nb');setTimeout(()=>process.stdout.write('c\\nlast'),30)"], {
      onStdoutLine: (l) => {
        lines.push(l);
        throw new Error("handler");
      },
    });
    expect(lines).toEqual(["a", "bc", "last"]);
    expect(r).toMatchObject({ exitCode: 0, stdout: "a\n\nbc\nlast", failed: false });
  });

  it("reports failures without throwing", async () => {
    expect(await exec.run("node", ["-e", "console.error('x');process.exit(3)"])).toMatchObject({ exitCode: 3, stderr: "x", failed: true, timedOut: false });
    expect(await exec.run("/nonexistent/program", [])).toMatchObject({ exitCode: -1, failed: true });
    expect(await exec.run("node", ["-e", "setInterval(()=>{},1e3)"], { timeoutMs: 50 })).toMatchObject({ timedOut: true });
  });

  it("keeps credentials away from child processes", () => {
    expect(exec.strippedEnv(["GH_TOKEN"], { PATH: "p", GH_TOKEN: "a", MY_API_KEY: "b", npm_config__authToken: "c", UNSET: undefined })).toEqual({ PATH: "p", GH_TOKEN: "a" });
  });

  it("finds programs and their versions", async () => {
    expect(await exec.which("node")).toMatch(/node/);
    expect(await exec.which("no-such-program")).toBeNull();
    expect(await exec.which("no-such-program")).toBeNull();
    expect(await exec.versionOf("node")).toBe(process.version);
    expect(await exec.versionOf("no-such-program")).toBeNull();
    expect(await exec.versionOf("node", ["-e", ""])).toBeNull();
  });
});

describe("what agents may see", () => {
  it("leaves out ignored files, links, .git and what is too large", () => {
    const root = repo({ "a.txt": "a", "big.txt": "x".repeat(100), ".gitignore": "out/\n*.log\n", "gone.txt": "" });
    write(root, { "out/x": "", "b.log": "", "nested/.git/config": "" });
    symlinkSync("a.txt", path.join(root, "link"));
    git(root, "rm", "-q", "--cached", "gone.txt");
    const dest = tmp();
    expect(materializeVisible(root, dest, 50)).toEqual({ files: 3, skipped: 2 });
    expect(existsSync(path.join(dest, "b.log"))).toBe(false);
    expect(isIgnored(root, "x/.git/config")).toBe(true);
    expect(isIgnored(root, "b.log")).toBe(true);
    symlinkSync("out", path.join(root, "dirlink"));
    expect([...ignoredPaths(root, ["dirlink/x", "no/such/file"])]).toEqual(["dirlink/x"]);
  });

  it("answers for folders that are no repository", () => {
    const dir = tmp();
    expect(visibleFiles(dir)).toBeNull();
    expect(unignoredDependencyDirs(dir)).toEqual([]);
    expect(untrackedDependencies(dir, ["node_modules/x.js"]).size).toBe(0);
    expect(() => materializeVisible(dir, tmp())).toThrow("is not a git repository");
    copyVisibleTree(dir, tmp());
  });

  it("treats a submodule that is not checked out as hidden, and copies nested repositories", () => {
    const root = repo();
    const sub = repo({ "s.txt": "s" });
    git(root, "-c", "protocol.file.allow=always", "submodule", "add", "-q", sub, "mod");
    commit(root);
    const dest = tmp();
    copyVisibleTree(root, dest);
    expect(readFileSync(path.join(dest, "mod/s.txt"), "utf8")).toBe("s");
    const clone = path.join(tmp(), "c");
    git(root, "clone", "-q", root, clone);
    expect([...ignoredPaths(clone, ["mod/s.txt"])]).toEqual(["mod/s.txt"]);
    copyVisibleTree(clone, tmp());
  });

  it("never guesses when git fails", () => {
    const root = repo({ "a.txt": "", "package.json": "{}" });
    expect(visibleFiles(root)).toEqual(["a.txt", "package.json"]);
    writeFileSync(path.join(root, ".git/index"), "broken");
    expect(() => visibleFiles(root)).toThrow("git ls-files failed");
    expect(() => ignoredPaths(root, ["a.txt"])).toThrow("git ls-files failed");
    expect(() => unignoredDependencyDirs(root)).toThrow("git ls-files failed");
    expect(declaredRuntimes(root)).toEqual([]);
  });

  it("shortens long text in the middle", () => {
    expect(clip("short", 10)).toBe("short");
    expect(clip("a".repeat(10) + "b".repeat(10), 4)).toBe("aa\n\n[... 16 characters omitted ...]\n\nbb");
  });
});

describe("run context", () => {
  it("names the platform and the limits", () => {
    expect(["darwin", "linux", "win32", "aix"].map((p) => platformName(p, "x64"))).toEqual(["macOS (x64)", "Linux (x64)", "Windows (x64)", "aix (x64)"]);
    const cfg = Config.parse({});
    expect((["claude-code", "opencode", "anthropic-api", "ollama", "codex"] as const).map((b) => turnBudget(cfg, b))).toEqual([40, 40, 40, 30, undefined]);
  });

  it("describes repository and stack", () => {
    const root = repo({
      "package.json": '{"engines":{"node":">=20"}}',
      ".nvmrc": "18",
      "go.mod": "go 1.22\n",
      "Cargo.toml": 'rust-version = "1.80"\n',
      "pyproject.toml": 'requires-python = ">=3.12"\n',
      ".python-version": "3.11\n",
    });
    expect(declaredRuntimes(root)).toEqual(["Node >=20", "Go 1.22", "Python >=3.12", "Rust 1.80"]);
    expect(declaredRuntimes(repo({ "package.json": "x", ".node-version": "20" }))).toEqual(["Node 20"]);
    levi(root, {}, { languages: ["Go"], frameworks: ["Gin"], packageManagers: ["npm"] });
    const ctx = { root, cfg: Config.parse({ fix: { testCommand: ["make", "t"] } }), depPolicy: DepPolicy.parse({}), workDir: "" };
    const info = gatherRunInfo({ role: "fix", ctx, stateRoot: root }, "codex");
    expect(info.stack).toMatchObject({ languages: ["Go"], frameworks: ["Gin"], testCommand: "make t" });
    expect(info.git).toMatchObject({ branch: "main", worktree: false });
    expect(gatherRunInfo({ role: "review", ctx, stateRoot: root }, "codex").stack).toBeUndefined();
    git(root, "checkout", "-q", "--detach");
    expect(gitPosition(root, "/elsewhere")).toMatchObject({ branch: undefined, worktree: true });
    expect(runContext(gatherRunInfo({ role: "fix", ctx, stateRoot: root }, "codex"))).toContain("a detached HEAD");
    const empty = tmp();
    git(empty, "init", "-q", "-b", "main");
    expect(gitPosition(empty, empty)).toMatchObject({ branch: "main", base: undefined });
    expect(gitPosition(tmp(), "")).toBeUndefined();
    writeFileSync(path.join(root, ".levi/project.yaml"), "a: [");
    expect(gatherRunInfo({ role: "fix", ctx, stateRoot: root }, "codex").stack!.languages).toEqual([]);
    expect(withRunContext({ role: "fix", ctx: { ...ctx, cfg: null as never }, stateRoot: root, system: "SYS" }, "codex")).toBe("SYS");
  });

  it("finds JSON with escaped quotes in an answer", () => {
    expect(extractJson('say {"a":"\\"}"} end')).toEqual({ a: '"}' });
  });
});

describe("choosing agents", () => {
  const task = (role: "verify" | "fix", root: string, cfg: Config) => ({ role, system: "", prompt: "", stateRoot: root, ctx: { root, cfg, depPolicy: DepPolicy.parse({}), workDir: "" } });

  it("falls back on limits, but not after files were edited", async () => {
    const root = repo();
    const cfg = Config.parse({ agents: { light: ["codex", "ollama"] } });
    let mess = false;
    const a = agents({
      codex: () => {
        if (mess) write(root, { "x.js": "" });
        throw new Error("429 rate limit");
      },
      ollama: () => "ok",
    });
    expect((await (await backendFor("verify", cfg)).run(task("verify", root, cfg))).text).toBe("ok");
    expect(io.err()).toMatch(/rate limit: 429 rate limit[\s\S]*falling back to .*Ollama/);
    expect(await (await backendFor("verify", cfg)).unavailable(cfg)).toBeNull();
    const deep = Config.parse({ agents: { deep: ["codex", "ollama"] } });
    const fixer = await backendFor("fix", deep);
    expect((await fixer.run(task("fix", root, deep))).text).toBe("ok");
    mess = true;
    await expect(fixer.run(task("fix", root, deep))).rejects.toThrow("429");
    expect(a.ollama.calls).toHaveLength(2);
    agents({
      codex: () => {
        throw new Error("bug");
      },
      ollama: () => "ok",
    });
    await expect((await backendFor("fix", deep)).run(task("fix", root, deep))).rejects.toThrow("bug");
  });

  it("spreads votes and explains when there is nobody", async () => {
    const cfg = Config.parse({});
    agents({ codex: () => "", ollama: () => "" });
    expect((await backendsFor("verify", cfg, 3)).map((b) => b.name)).toEqual(["ollama", "codex", "ollama"]);
    expect((await backendsFor("verify", cfg, 1)).map((b) => b.name)).toEqual(["ollama"]);
    expect((await backendFor("review", cfg, { avoid: ["codex"] })).name).toBe("ollama");
    expect((await backendFor("review", cfg, { avoid: ["codex", "ollama"] })).name).toBe("codex");
    await expect(backendFor("fix", cfg, { override: "cursor" })).rejects.toThrow("backend cursor is not available: not here");
    const table = await routingTable(Config.parse({ agents: { mode: "single" } }));
    expect(table.find((r) => r.role === "verify")).toMatchObject({ backend: "codex", fallbacks: ["ollama"] });
    agents({});
    expect(await candidates("fix", cfg)).toEqual([]);
    expect((await routingTable(cfg))[0]).toMatchObject({ fallbacks: [] });
    await expect(backendsFor("verify", cfg, 2)).rejects.toThrow(/no agent backend available:\n[\s\S]*codex: not here/);
  });
});

describe("scanner output", () => {
  const root = repo({ "a.js": "one\ntwo\n" });
  const run = (results: object[], rules: object[] = [], name?: string) => ({ runs: [{ tool: { driver: { name, rules } }, results }] }) as never;

  it("reads severities", () => {
    expect([9.5, 7, 5, 1, 0].map((n) => normalizeSeverity(n))).toEqual(["critical", "high", "medium", "low", "info"]);
    expect([undefined, "error", "weird"].map((x) => normalizeSeverity(x as never))).toEqual(["medium", "high", "medium"]);
  });

  it("reads sparse SARIF", () => {
    expect(parseSarif({}, root)).toEqual([]);
    expect(parseSarif({ runs: [{}] }, root)).toEqual([]);
    const loc = (uri: string, startLine?: number, endLine?: number) => [{ physicalLocation: { artifactLocation: { uri }, region: { startLine, endLine } } }];
    const [a, b, c, d, e] = parseSarif(
      run(
        [{}, { ruleIndex: 0, locations: loc("a.js", 1, 2) }, { ruleId: "iac", locations: loc("missing.js", 1) }, { ruleId: "vuln" }, { ruleId: "x", locations: loc("a.js") }],
        [
          { id: "R0", properties: { tags: ["HIGH", "CWE-89: x", "owasp-a03:2021"], cwe: "CWE-79" } },
          { id: "iac", properties: { tags: ["IaC"], cwe: ["CWE-1"] } },
          { id: "vuln", properties: { tags: ["vulnerability"] }, defaultConfiguration: { level: "note" } },
        ],
        "My Tool",
      ),
      root,
    );
    expect(a).toMatchObject({ tool: "my-tool", ruleId: "unknown", title: "unknown", severity: "medium" });
    expect(b).toMatchObject({ ruleId: "R0", severity: "high", cwe: ["CWE-89", "CWE-79"], endLine: 2 });
    expect(c!.owaspTop10).toEqual(["A02"]);
    expect(d!.owaspTop10).toEqual(["A03"]);
    expect(e!.line).toBeUndefined();
    expect(parseSarif(run([{ ruleId: "k" }]), root, "gitleaks")[0]).toMatchObject({ severity: "high", title: "Possible secret (k)" });
  });

  it("reads sparse osv-scanner output", () => {
    expect(parseOsvScannerJson({}, root)).toEqual([]);
    const f = parseOsvScannerJson(
      {
        results: [
          {},
          {
            packages: [
              {},
              { package: { name: "a", version: "1" } },
              {
                package: { name: "a", version: "1" },
                groups: [{}, { ids: ["GO-1"] }],
                vulnerabilities: [
                  {
                    id: "GO-1",
                    affected: [
                      {},
                      { package: { name: "other" }, ranges: [{ events: [{ fixed: "9" }] }] },
                      { ranges: [{ type: "GIT", events: [{ fixed: "abc" }] }, {}, { events: [{}, { fixed: "2" }] }] },
                    ],
                  },
                ],
              },
              { package: { name: "m", version: "1" }, vulnerabilities: [{ id: "MAL-1" }] },
            ],
          },
        ],
      },
      root,
    );
    expect(f.map((x) => [x.ruleId, x.severity, x.fixedVersions, x.category])).toEqual([
      ["GO-1", "medium", ["2"], "vulnerable-dependency"],
      ["MAL-1", "critical", [], "malicious-package"],
    ]);
  });

  it("collapses one defect reported twice", () => {
    const pkg = (fp: string, message: string, o = {}) => finding({ fingerprint: fp, file: undefined, line: undefined, packageName: "a", packageVersion: "1", ruleId: fp, message, ...o });
    expect(dedupe([pkg("1", "CVE-1, x"), pkg("2", "(CVE-1)"), pkg("3", "CVE-2")]).map((f) => f.absorbed)).toEqual([["2"], []]);
    const at = (fp: string, tool: string, line?: number, o = {}) => finding({ fingerprint: fp, tool, line, ...o });
    const n = (...f: LedgerEntry[]) => dedupe(f).length;
    expect(n(at("1", "x", 5), at("2", "y", 8))).toBe(1);
    expect(n(at("1", "x", 5), at("2", "y", 9))).toBe(2);
    expect(n(at("1", "x", 5), at("2", "x", 6))).toBe(2);
    expect(n(at("1", "x"), at("2", "y"))).toBe(1);
    expect(n(at("1", "x"), at("2", "y", 1))).toBe(2);
    expect(n(at("1", "x", 5), at("2", "y", 5, { category: "other" }))).toBe(2);
    expect(dedupe([at("1", "x"), at("1", "x")])[0]!.absorbed).toEqual([]);
    expect(fingerprint({ tool: "t", ruleId: "r", packageName: "a" })).toMatch(/^t:/);
  });

  it("maps to OWASP", () => {
    expect([normalizeCwe("none"), normalizeTop10("x"), normalizeTop10("A03:2017"), normalizeTop10("A99:2021"), normalizeTop10("A99"), normalizeTop10("a05:2025")]).toEqual([
      null,
      null,
      null,
      null,
      null,
      "A05",
    ]);
    expect(mapOwasp(["zzz", "CWE-99999"], ["bogus"], "config")).toEqual({ owaspTop10: ["A02"], asvs: ["V13"] });
    expect([top10Label("A99"), asvsLabel("V99")]).toEqual(["A99:2025 ?", "V99 ?"]);
  });
});

describe("the findings ledger", () => {
  const facts = (o: object) => ProjectFacts.parse({ name: "x", detectedAt: "", ...o });

  it("weighs severity by who can reach the code", () => {
    const f = finding({ scannerSeverity: "medium" });
    expect(weighSeverity(f, null)).toBe("medium");
    expect(weighSeverity(f, facts({ exposure: "internet" }))).toBe("high");
    expect(weighSeverity(f, facts({ exposure: "unknown", frameworks: ["Express"] }))).toBe("high");
    expect(weighSeverity(f, facts({ exposure: "library" }))).toBe("low");
    expect(weighSeverity({ ...f, file: "test/a.js" }, facts({}))).toBe("low");
    expect(weighSeverity({ ...f, category: "malicious-package" }, facts({}))).toBe("critical");
  });

  it("rates a confirmed finding by what an attack needs", () => {
    const web = facts({ exposure: "internet" });
    const rate = (claimed: string, access: string | undefined, needs = 0, o: object = {}) =>
      weighSeverity(
        finding({
          scannerSeverity: claimed as never,
          verification: { verdict: "true_positive", votes: { tp: 1, fp: 0, unsure: 0 }, rationale: "", access: access as never, preconditions: Array.from({ length: needs }, () => "x") },
          ...o,
        }),
        web,
      );
    // Anyone, without conditions: as claimed, raised for the internet, but not to critical.
    expect([rate("critical", "none"), rate("high", "none"), rate("medium", "none")]).toEqual(["critical", "high", "high"]);
    expect([rate("high", "login"), rate("high", "none", 2), rate("high", "admin")]).toEqual(["medium", "medium", "medium"]);
    // Never more than one step below the claim.
    expect([rate("critical", "local"), rate("high", "local"), rate("high", "none", 3), rate("medium", "local")]).toEqual(["high", "medium", "medium", "low"]);
    // Without the verifier's answer, or for what it cannot judge, nothing changes.
    expect(rate("high", undefined)).toBe("critical");
    expect(rate("high", "local", 0, { knownExploited: true })).toBe("critical");
    expect(rate("high", "local", 0, { tool: "gitleaks" })).toBe(weighSeverity(finding({ tool: "gitleaks" }), web));
  });

  it("moves the deadline with the rating", () => {
    const f = finding({ severity: "high", dueAt: "2026-01-31", verification: { verdict: "true_positive", votes: { tp: 1, fp: 0, unsure: 0 }, rationale: "", access: "login", preconditions: [] } });
    expect(rerate(f, null, Config.parse({}))).toBe("high");
    expect(f).toMatchObject({ severity: "medium", dueAt: "2026-04-01" });
    expect(rerate(f, null, Config.parse({}))).toBeNull();
  });

  it("finds an owner", async () => {
    const root = repo({ "src/a.js": "", "docs/x.md": "", CODEOWNERS: "# team\n\n*.js @js\n/docs/ @docs @w\nnobody\n" });
    expect(await ownerHint(root, undefined)).toBeUndefined();
    expect(await ownerHint(root, "src/a.js", "CODEOWNERS")).toBe("@js (CODEOWNERS *.js)");
    expect(await ownerHint(root, "docs/x.md", "CODEOWNERS")).toBe("@docs @w (CODEOWNERS /docs/)");
    expect(await ownerHint(root, "README", "CODEOWNERS")).toBe("component: README/");
    expect(await ownerHint(root, "src/a.js", "gone")).toBe("Dev (top committer, 1/1 recent commits)");
  });

  it("follows findings from scan to scan", async () => {
    const root = tmp();
    const e = (fp: string, o: Partial<LedgerEntry> = {}) => finding({ fingerprint: fp, ruleId: fp, ...o });
    const ledger = {
      version: 1 as const,
      updatedAt: "",
      findings: [
        e("open"),
        e("fixed", { status: "fixed", baseline: true }),
        e("fp", { status: "false_positive" }),
        e("gone"),
        e("goneFp", { status: "false_positive" }),
        e("other", { tool: "x" }),
        e("accept"),
        e("absorbed"),
      ],
    };
    const suppressions = {
      version: 1 as const,
      suppressions: [
        { match: "rule:accept", reason: "ok", owner: "me" },
        { match: "path:lib/**/?.js", reason: "vendored", owner: "me", expires: "2999-01-01" },
        { match: "new", reason: "old", owner: "me", expires: "2001-01-01" },
      ],
    };
    const s = await mergeScan(ledger, [e("open", { absorbed: ["absorbed"] }), e("fixed"), e("fp"), e("accept"), e("new"), e("lib", { file: "lib/x/a.js" })], {
      cfg: Config.parse({}),
      project: null,
      suppressions,
      root,
      completeTools: ["opengrep"],
    });
    expect(s).toEqual({ new: 1, reopened: 1, fixed: 1, stillOpen: 2, suppressed: 1 });
    expect(Object.fromEntries(ledger.findings.map((f) => [f.fingerprint, f.status]))).toEqual({
      open: "open",
      fixed: "reopened",
      fp: "false_positive",
      gone: "fixed",
      goneFp: "false_positive",
      other: "open",
      accept: "accepted",
      absorbed: "open",
      new: "open",
      lib: "accepted",
    });
    expect(ledger.findings.at(-1)).toMatchObject({ note: "vendored (owner: me, until 2999-01-01)", dueAt: undefined });
    ledger.findings[0]!.baseline = true;
    expect(markBaseline(ledger)).toBe(4);
    expect(isSuppressed(finding({ file: undefined }), suppressions)).toBeNull();
  });
});

describe("earlier reports", () => {
  it("guesses kinds, severities and states", () => {
    expect(["bugcrowd.csv", "pentest.pdf", "xbow.json", "soc2.md", "x.md"].map((s) => guessKind(s))).toEqual(["bug-bounty", "pentest", "agentic", "audit", "other"]);
    expect(["Critical", "P2", "moderate", "S4", "informational", "9.1", "7", "4.5", "2", "0", ""].map((s) => reportSeverity(s))).toEqual([
      "critical",
      "high",
      "medium",
      "low",
      "info",
      "critical",
      "high",
      "medium",
      "low",
      "info",
      "medium",
    ]);
    expect(["Resolved", "won't fix", "triaged", undefined].map(normalizeStatus)).toEqual(["fixed", "accepted", "open", "unknown"]);
  });

  it("reads SARIF exports", async () => {
    const loc = (startLine?: number) => [{ physicalLocation: { artifactLocation: { uri: "a.js" }, region: { startLine } } }];
    const doc = {
      runs: [
        {},
        {
          tool: { driver: { name: "Xbow", rules: [{ id: "r", shortDescription: { text: "SQLi" }, properties: { tags: ["CWE-89"], "security-severity": "9.1" } }] } },
          results: [
            { ruleId: "r", locations: loc(3), suppressions: [{}] },
            { message: { text: "first\nsecond" }, level: "error", locations: loc(), baselineState: "absent" },
            { level: "note" },
            { ruleId: "cwe-79" },
          ],
        },
      ],
    };
    expect(parseSarifReport({}).findings).toEqual([]);
    const { tool, findings } = parseSarifReport(doc);
    expect(tool).toBe("Xbow");
    expect(findings.map((f) => [f.title, f.severity, f.status, f.location, f.cwe[0], f.owaspTop10.length])).toEqual([
      ["SQLi", "critical", "accepted", "a.js:3", "CWE-89", 1],
      ["first", "high", "fixed", "a.js", undefined, 0],
      ["finding", "low", "open", "", undefined, 0],
      ["cwe-79", "medium", "open", "", "CWE-79", 1],
    ]);
    const dir = tmp();
    write(dir, { "r.sarif": JSON.stringify(doc), "bad.json": "{", "other.json": "{}" });
    expect((await ingestReport(path.join(dir, "r.sarif"), { id: "R1" })).report).toMatchObject({ kind: "agentic", extraction: "parsed", vendor: "Xbow" });
    for (const f of ["bad.json", "other.json"]) expect((await ingestReport(path.join(dir, f), { id: "R1" })).report.extraction).toBe("none");
  });

  it("reads CSV exports", async () => {
    expect(parseCsv('a,"b ""q"", x"\r\n\n,\nlast')).toEqual([["a", 'b "q", x'], ["last"]]);
    expect(parseCsv("a\n")).toEqual([["a"]]);
    expect(parseCsvReport("title")).toBeNull();
    expect(parseCsvReport("a,b\n1,2")).toBeNull();
    expect(parseCsvReport("id,title,cvss,weakness,url\n7,XSS,6.1,CWE-79,/x\n9,\n,B")).toMatchObject([
      { id: "7", severity: "medium", cwe: ["CWE-79"], location: "/x", summary: "CWE-79" },
      { id: "F3", title: "B" },
    ]);
    const dir = tmp();
    write(dir, { "x.csv": "a,b\n1,2" });
    expect((await ingestReport(path.join(dir, "x.csv"), { id: "R1" })).report.extraction).toBe("none");
  });

  it("turns documents into text for the agent", async () => {
    const dir = tmp();
    write(dir, { "r.html": "<style>x</style><p>SQL&nbsp;&lt;b&gt; &amp;</p>", "r.docx": "", "r.pdf": "", "long.md": "z".repeat(120_010) });
    const seen: string[] = [];
    const answer = (...texts: string[]) => ({ id: "R1", agent: async ({ prompt }: { prompt: string }) => (seen.push(prompt), { text: texts.shift()! }) });
    const ok = JSON.stringify({ kind: "Bug Bounty", findings: [{ id: 5, title: "t", cwe: [79, "CWE-89 x"] }, { title: "u" }] });
    const r = await ingestReport(path.join(dir, "r.html"), answer('{"findings":[{}]}', ok));
    expect(seen[0]).toContain("SQL <b> &");
    expect(seen[1]).toContain("was not valid JSON for the schema:\nfindings.0.title");
    expect(r.report).toMatchObject({ kind: "bug-bounty", findings: [{ id: "5", cwe: ["CWE-79", "CWE-89"] }, { id: "F2" }] });
    expect((await ingestReport(path.join(dir, "r.html"), answer("no", "no"))).note).toContain("the agent's extraction did not validate");
    expect((await ingestReport(path.join(dir, "long.md"), answer('{"kind":"poem"}'))).note).toContain("only the first 120000 characters");
    expect(seen.at(-1)).toContain("[... truncated: 10 more characters ...]");
    const read = (f: string) => ingestReport(path.join(dir, f), { id: "R1" });
    await expect(read("r.docx")).rejects.toThrow("Word files");
    await expect(read("r.pdf")).rejects.toThrow("needs pdftotext");
    programs.set("pdftotext", () => ({ exitCode: 1, stderr: "bad" }));
    await expect(read("r.pdf")).rejects.toThrow("pdftotext failed: bad");
    programs.set("pdftotext", () => "few");
    await expect(read("r.pdf")).rejects.toThrow("almost no text");
    programs.set("pdftotext", () => "words ".repeat(50));
    expect((await read("r.pdf")).report.extraction).toBe("none");
    writeFileSync(path.join(dir, "huge.txt"), Buffer.alloc(50 * 1024 * 1024 + 1));
    await expect(read("huge.txt")).rejects.toThrow("larger than 50 MB");
  });

  it("digests findings for prompts", () => {
    const f = { id: "1", title: "t", severity: "high" as const, status: "open" as const, location: "/x", cwe: ["CWE-1"], owaspTop10: [], summary: "s", recommendation: "" };
    const report = (o: object, n = 1) =>
      ({ id: "R1", kind: "pentest", vendor: "", date: "", title: "", source: "", extraction: "none", addedAt: "", facts: [], findings: Array(n).fill(f), ...o }) as PriorReport;
    const d = priorFindingsDigest([report({ vendor: "Acme", date: "2025" }, 3), report({ findings: [{ ...f, location: "", cwe: [], summary: "" }] })], 2);
    expect(d).toMatch(/^- \[R1 pentest Acme 2025\] 1 HIGH open: t @ \/x.*CWE-1/);
    expect(d).toContain("- ... 2 more");
    expect(priorFindingsDigest([report({ findings: [{ ...f, location: "", cwe: [] }] })])).toContain("[R1 pentest] 1 HIGH open: t");
  });
});

const TM = ThreatModel.parse({
  system: "s",
  context: "c",
  assets: [{ name: "DB", description: "a|b", sensitivity: "high" }],
  entryPoints: [
    { name: "API", description: "", trustBoundary: "", reachableAssets: ["db", "nothing"] },
    { name: "Admin", description: "x", trustBoundary: "vpn" },
  ],
  threats: [
    ["T1", "low", "rare", "V8"],
    ["T2", "high", "rare", "V1"],
    ["T3", "high", "likely", "V99"],
  ].map(([id, impact, likelihood, v]) => ({ id, threat: `threat ${id}`, stride: ["tampering"], actor: "insider", impact, likelihood, status: "unmitigated", asvs: [v], owaspTop10: ["A05", "A01"] })),
  deprioritized: [{ threat: "x", reason: "y" }],
  openQuestions: ["who?"],
  mitigations: [{ mitigation: "encode", threatIds: ["T1", "T2"], closesClass: "yes", effort: "S" }],
  provenance: { mode: "bootstrap", date: "2026-01-01" },
});

describe("the threat model as Markdown", () => {
  const report = (o = {}) =>
    ({
      id: "R1",
      kind: "pentest",
      vendor: "A|B",
      date: "",
      title: "",
      source: "",
      extraction: "none",
      addedAt: "",
      facts: [],
      findings: [
        { id: "1", title: "XSS", severity: "high", status: "open", location: "", cwe: [], owaspTop10: [], summary: "", recommendation: "" },
        { id: "2", title: "x", severity: "low", status: "fixed", location: "/", cwe: [], owaspTop10: [], summary: "", recommendation: "" },
      ],
      ...o,
    }) as PriorReport;
  const facts = (ci?: object) =>
    ProjectFacts.parse({
      name: "n",
      detectedAt: "",
      profileBy: "agent",
      exposureEvidence: ["e"],
      ...(ci ? { ciSecurity: { checkedAt: "", providers: [], tooling: {}, gaps: [], findings: 0, ...ci } } : {}),
    });

  it("orders threats and shows what was tested", () => {
    const md = renderThreatModel(TM, facts({ providers: ["gha"], tooling: { sast: ["semgrep"] }, gaps: ["dast"], findings: 2 }), { reports: [report()], detailed: true });
    expect([...md.matchAll(/^\| (T\d)/gm)].map((m) => m[1])).toEqual(["T3", "T2", "T1"]);
    expect(md).toContain("a\\|b");
    expect(md).toContain("- who?");
    expect(md).toContain("not yet confirmed by the owner");
    expect(md).toContain("**CI/CD (gha):** sast: semgrep");
    expect(md).toContain("**CI/CD gaps:** dast");
    expect(md).toContain("**Risky pipeline patterns:** 2");
    expect(md).toMatch(/\| R1 \| pentest \| A\\\|B \| — \| 2 \| 1 \|/);
    expect(md).toContain("| R1/1 | high | open | — | XSS |");
  });

  it("keeps private findings out", () => {
    const md = renderThreatModel({ ...TM, threats: [], openQuestions: [] }, facts({ providers: ["gha"] }), { reports: [report()], detailed: false });
    expect(md).not.toContain("XSS");
    expect(md).toContain("not committed");
    expect(md).toContain("no security tooling");
    expect(md).toContain("- none");
    expect(md).toContain("none tagged");
    expect(renderThreatModel(TM, facts({}))).toContain("no pipelines found");
    expect(renderThreatModel(TM)).not.toContain("Exposure");
  });
});

describe("the context pack", () => {
  const facts = ProjectFacts.parse({ name: "n", detectedAt: "", profileBy: "agent" });

  it("copes with gaps in the threat model", () => {
    expect(mermaidDataFlow(TM)).toContain('subgraph B0["unspecified"]');
    expect(mermaidDataFlow(null)).toBeNull();
    const md = renderSecurityContext(facts, TM, null);
    expect(md).toContain("not yet confirmed");
    expect(md.indexOf("(ASVS V1)")).toBeLessThan(md.indexOf("(ASVS V8)"));
    expect(agentsBlock(facts, TM)).toContain("- Trust boundaries: vpn.");
    expect(agentsBlock(facts, null)).toContain("Data: unspecified. Auth: unspecified");
  });

  it("asks before touching AGENTS.md", async () => {
    const root = repo();
    levi(root);
    const names = async (o: object) => (await writeContextPack(root, o)).map((f) => path.basename(f));
    expect(await names({ agentsMd: "ask" })).toEqual(["SECURITY_CONTEXT.md"]);
    setTty(true);
    answers.push(false, true, true);
    expect(await names({ agentsMd: "ask" })).toEqual(["SECURITY_CONTEXT.md"]);
    expect(await names({ agentsMd: "ask", securityMd: true })).toEqual(["SECURITY_CONTEXT.md", "AGENTS.md", "SECURITY.md"]);
    await names({ agentsMd: "ask", securityMd: true });
    expect(asked[0]).toContain("a new AGENTS.md");
    expect(asked[2]).toContain("section to AGENTS.md so");
    expect(io.err()).toContain("SECURITY.md exists: left as is");
  });

  it("adds an SBOM when trivy is there", async () => {
    const root = repo();
    levi(root);
    await writeContextPack(root, { sbom: true });
    expect(io.err()).toContain("SBOM skipped");
    programs.set("trivy", () => ({ exitCode: 1, stderr: "no db" }));
    await writeContextPack(root, { sbom: true });
    expect(io.err()).toContain("SBOM failed (trivy exit 1): no db");
    programs.set("trivy", (a) => (writeFileSync(a[a.indexOf("--output") + 1]!, "{}"), ""));
    expect((await writeContextPack(root, { sbom: true })).at(-1)).toMatch(/sbom.cdx.json$/);
  });
});

describe("plans", () => {
  const dep = (final: string, o: object = {}) =>
    ({
      candidate: { ecosystem: "npm", name: final, version: "2", reason: "outdated" },
      final,
      gate: { verdict: final, reasons: final === "hold" ? ["too new"] : [], signals: [] },
      evidence: {},
      ...o,
    }) as never;
  const input = (o: Partial<PlanInput> = {}): PlanInput =>
    ({
      project: ProjectFacts.parse({ name: "n", detectedAt: "" }),
      threatModel: null,
      findings: [],
      deps: [],
      removals: [],
      ci: { providers: [], files: [], tooling: [], gaps: [], findings: [] },
      priorReports: [],
      scan: { ran: [], skipped: [] },
      ...o,
    }) as PlanInput;
  const prior = {
    id: "R1",
    kind: "pentest",
    facts: [],
    findings: [
      { id: "1", title: "a", severity: "high", status: "open", location: "/x" },
      { id: "2", title: "b", severity: "low", status: "fixed", location: "" },
      { id: "3", title: "c", severity: "low", status: "unknown", location: "" },
    ],
  } as never;
  const full = input({
    findings: [
      finding({ fingerprint: "gitleaks:0123456789abcdef01", tool: "gitleaks", ruleId: "key", title: "Secret", line: undefined }),
      finding({ fingerprint: "gitleaks:0123456789abcdef02", verification: { verdict: "true_positive", rationale: "real", votes: 1, confidence: 1, by: "x", at: "" } as never }),
      finding({ fingerprint: "osv", packageName: "a", file: undefined, line: undefined, severity: "medium" }),
      finding({ fingerprint: "eol", ruleId: "levi.eol.nodejs", message: "Upgrade to Node.js 22.1", severity: "medium" }),
      finding({ fingerprint: "gh", file: undefined, line: undefined, severity: "low" }),
    ],
    deps: [dep("allow", { agent: { verdict: "allow", reasons: ["ok"] } }), dep("hold"), dep("block")],
    removals: [{ ecosystem: "npm", name: "evil", version: "", reason: "malicious" } as never],
    ci: { providers: ["gha"], files: [], tooling: [{ category: "sast", tool: "semgrep", file: "" }], gaps: ["dast"], findings: [] } as never,
    priorReports: [prior],
    scan: { ran: ["opengrep"], skipped: ["trivy"] },
  });
  const agentPlan = (items: object[], notInPlan: object[] = []) =>
    ({
      summary: "sum",
      items: items.map((i) => ({ title: "t", priority: "next", kind: "code-fix", refs: [], threats: [], why: "", approach: "", effort: "S", risk: "", manualSteps: [], ...i })),
      notInPlan,
      openQuestions: ["q?"],
    }) as never;
  const meta = { backend: "codex", project: "n", allFingerprints: full.findings.map((f) => f.fingerprint) };

  it("describes everything to the agent", () => {
    const text = planPrompt(full, buildContext(full, 1), "TM");
    for (const s of [
      "CI/CD: gha; tooling: sast:semgrep",
      "skipped: trivy",
      "F1 HIGH [gitleaks key] Secret @ src/db.js:?",
      "true_positive (real)",
      "a@undefined",
      "repository settings on GitHub",
      "gate: too new",
      "reviewer: ok",
      "M1 CRITICAL remove npm:evil@? ",
      "R1/1 HIGH pentest: a @ /x",
      "G1 LOW",
    ])
      expect(text).toContain(s);
    expect(text).not.toContain("R1/2");
    expect(planPrompt(input(), buildContext(input(), 0), "")).toMatch(/no pipelines found[\s\S]*Scanners that ran: none\n/);
  });

  it("turns the agent's plan into commands", () => {
    const p = finalizePlan(
      agentPlan(
        [
          { refs: ["f1", "F2", "F2", "F99"], threats: ["T1", "x"], risk: "a lot", why: "w", approach: "a", manualSteps: ["look"] },
          { refs: ["F3", "F4"], kind: "upgrade" },
          { refs: ["D1", "D2", "D3", "M1"], kind: "dependency" },
          { refs: [] },
          { refs: [], kind: "design" },
        ],
        [
          { refs: ["F5"], reason: "fine | ok" },
          { refs: ["nope"], reason: "" },
        ],
      ),
      buildContext(full, 0),
      meta,
    );
    const by = (r: string) => p.items.find((i) => i.refs.includes(r))!;
    expect(by("F1").commands).toEqual(["levi fix gitleaks:0123456789abcdef01 gitleaks:0123456789abcdef02"]);
    expect(by("F1").manualSteps[0]).toContain("Rotate or revoke");
    expect(by("F4").commands).toEqual(["levi upgrade nodejs@22.1", "levi deps --test"]);
    expect(by("D2").commands).toEqual(["levi deps --test"]);
    expect(by("D2").manualSteps.join("\n")).toMatch(/the gate said hold \(too new\)[\s\S]*see the deps report[\s\S]*Remove evil@\?/);
    expect(p.droppedRefs).toEqual(["nope", "F99"]);
    expect(p.items.filter((i) => i.autoAdded).map((i) => [i.title, i.priority])).toEqual([
      ["Earlier report findings not yet covered", "now"],
      ["CI/CD coverage gaps", "later"],
    ]);
    const md = renderPlan(p);
    for (const s of [
      "**Could break:** a lot",
      "threats T1",
      "added by levi",
      "(verifier: true positive)",
      "(not verified)",
      "fine \\| ok",
      "unknown reference(s), ignored: nope, F99",
      "- q?",
      "levi deps --test\n```\n\nOr run",
    ])
      expect(md).toContain(s);
  });

  it("renders an empty plan, and one of design work only", () => {
    const md = renderPlan(finalizePlan(agentPlan([]), buildContext(input(), 0), meta));
    expect(md).toContain("Nothing to fix");
    expect(md).toContain("| CI/CD | no pipelines |");
    expect(renderPlan({ ...finalizePlan(agentPlan([{ kind: "design" }]), buildContext(input(), 0), meta), summary: "" })).not.toMatch(/Covers|Run everything|## Summary/);
    expect(shortFingerprint("a".repeat(20), ["a".repeat(20), "a".repeat(21)])).toBe("a".repeat(20));
  });
});

describe("regression tests an agent writes", () => {
  const f = finding();
  const run = async (reply: (root: string, n: number) => string, fix: object = {}, green = true) => {
    const root = repo({ "src/db.js": "bad" });
    write(root, { "src/db.js": "good" });
    let n = 0;
    const backend = fakeBackend("ollama", () => reply(root, ++n));
    const cfg = Config.parse({ fix: { regressionTests: { fileCommand: ["one", "{files}"], retries: 0 }, ...fix } });
    const r = await writeRegressionTest(f, { backend, ctx: { root, cfg, depPolicy: DepPolicy.parse({}), workDir: "" }, stateRoot: root, fixFiles: ["src/db.js"], diff: "", suiteGreenOnHead: green });
    expect(readFileSync(path.join(root, "src/db.js"), "utf8")).toBe("good"); // whatever happens, the fix stays
    if (r.status !== "verified") expect(git(root, "status", "--porcelain")).toBe("M src/db.js");
    return `${r.status}: ${r.detail}`;
  };
  const add = (root: string, text = "<status>written</status>") => (write(root, { "test/a.test.js": "" }), text);
  /** Answers with the first reply on the patched code, the second on the original. */
  const onCode = (fixed: object, original: object) => programs.set("one", (_a, o) => (readFileSync(path.join(o.cwd!, "src/db.js"), "utf8") === "good" ? fixed : original));

  it("are skipped when they cannot be checked", async () => {
    expect(await run(() => "", { regressionTests: { enabled: false } })).toBe("skipped: regression tests disabled");
    expect(await run(() => "", { regressionTests: {} })).toContain("no test command");
    expect(await run(() => "", { regressionTests: {}, testCommand: ["make"] }, false)).toContain("already fails on HEAD");
  });

  it("are thrown away when the agent breaks the rules", async () => {
    expect(
      await run(() => {
        throw new Error("limit");
      }),
    ).toBe("unverified: test writer failed: limit");
    expect(await run((r) => (write(r, { "src/db.js": "changed" }), ""))).toBe("unverified: test writer modified the patch");
    expect(await run(() => "")).toBe("unverified: no test file written");
    expect(await run((r) => (write(r, { "src/new.js": "" }), add(r)))).toBe("unverified: test writer touched non-test files: src/new.js");
    expect(await run(() => "<status>not_testable</status>")).toBe("not_testable: test writer: not testable");
  });

  it("must fail on the original code, for the right reason", async () => {
    onCode({ exitCode: 1 }, {});
    expect(await run((r) => add(r))).toBe("unverified: test fails with the patch applied");
    onCode({ timedOut: true }, {});
    expect(await run((r) => add(r))).toBe("unverified: test fails with the patch applied");
    onCode({}, { timedOut: true });
    expect(await run((r) => add(r))).toBe("unverified: test timed out on the unpatched code");
    onCode({}, {});
    expect(await run((r) => add(r))).toContain("does not detect the bug");
    onCode({}, { exitCode: 1, stderr: "SyntaxError: x" });
    expect(await run((r) => add(r))).toContain('cannot load ("SyntaxError")');
    onCode({}, { exitCode: 1, stderr: "AssertionError" });
    expect(await run((r) => add(r))).toMatch(/^verified: fails on the unpatched code \(exit 1\)/);
  });
});

describe("project state", () => {
  it("explains broken files", () => {
    const root = tmp();
    const state = new ProjectState(root);
    write(root, { ".seccli/config.yaml": "" });
    expect(state.exists()).toBe(false);
    expect(io.err()).toContain("git mv .seccli .levi");
    expect(() => state.project()).toThrow("run `levi init` first");
    expect(state.repoConfigRaw()).toEqual({});
    write(root, {
      ".levi/.gitignore": ".work/",
      ".levi/config.yaml": "",
      ".levi/project.yaml": "name: 5\n",
      ".levi/suppressions.yaml": "suppressions: [{match: x, reason: r, owner: o, expires: someday}]\n",
    });
    state.ensure();
    expect(readFileSync(path.join(root, ".levi/.gitignore"), "utf8")).toBe(".work/\nprivate/\n");
    expect(state.repoConfigRaw()).toEqual({});
    writeFileSync(state.p("config.yaml"), "[1]");
    expect(state.repoConfigRaw()).toEqual({});
    expect(() => state.project()).toThrow(/project.yaml is invalid:\n {2}name: /);
    state.suppressions();
    expect(io.err()).toContain('"x" has an invalid expires date (someday)');
  });

  it("keeps earlier reports in one place", () => {
    const state = new ProjectState(tmp());
    const local = state.savePriorReports({ version: 1, reports: [] }, "local");
    const shared = state.savePriorReports({ version: 1, reports: [] }, "repo");
    expect([existsSync(local), existsSync(shared)]).toEqual([false, true]);
    expect(readFileSync(shared, "utf8")).toContain("anyone who can read the repo");
    state.savePriorReports({ version: 1, reports: [] }, "local");
    expect(existsSync(shared)).toBe(false);
  });

  it("drops an unapproved nested setting", () => {
    expect(effectiveConfig("/nonexistent/repo", { fix: { regressionTests: { fileCommand: ["evil"] } } }).fix.regressionTests.fileCommand).toBeUndefined();
  });
});
