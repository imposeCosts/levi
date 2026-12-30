import { existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { Config } from "../src/config/schema.js";
import { rescanDependencies, rescanFiles, sastBinary, scanRepo } from "../src/scanners/run.js";
import { parseSarif } from "../src/scanners/normalize.js";
import { RULE_PACKS, rulesHome } from "../src/scanners/rules.js";
import { mergeScan } from "../src/triage/ledger.js";
import * as exec from "../src/util/exec.js";
import { capture, git, isolate, levi, osvJson, programs, ran, repo, sarif, stubFetch, tmp, write } from "./support.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig()));
isolate();

let root: string;
let work: string;
let io: ReturnType<typeof capture>;
const off = { sast: "off", secrets: false, sca: false, trivy: false, ci: false, agentTooling: false, appChecks: false, modelFiles: false, eol: false } as const;
const cfgWith = (scanners: object) => Config.parse({ scanners: { ...off, ...scanners } });
const reportTo = (args: string[], flag: string, text: string) => writeFileSync(args[args.indexOf(flag) + 1]!, text);

beforeEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  io = capture();
  programs.clear();
  ran.length = 0;
  root = repo({ "src/db.js": "query(x)\n", ".gitignore": "node_modules/\n.levi/\nlocal.js\n" });
  work = levi(root).workDir;
});

describe("choosing the code scanner", () => {
  it("prefers opengrep, honours the setting", async () => {
    expect(await sastBinary(cfgWith({ sast: "auto" }))).toBeNull();
    programs.set("semgrep", () => "");
    expect(await sastBinary(cfgWith({ sast: "auto" }))).toBe("semgrep");
    programs.set("opengrep", () => "");
    expect(await sastBinary(cfgWith({ sast: "auto" }))).toBe("opengrep");
    expect(await sastBinary(cfgWith({ sast: "semgrep" }))).toBe("semgrep");
    expect(await sastBinary(cfgWith({ sast: "off" }))).toBeNull();
  });
});

describe("full scan", () => {
  it("runs every scanner and combines the findings", async () => {
    stubFetch([]);
    programs.set("opengrep", () => sarif([{ ruleId: "sqli" }, { ruleId: "ignored", file: "local.js" }]));
    programs.set("gitleaks", (a) => {
      reportTo(a, "--report-path", sarif([{ ruleId: "aws-key", file: "src/db.js", line: 3 }]));
      return "";
    });
    programs.set("osv-scanner", (a) => (a[0] === "--version" ? "osv-scanner version: 2.1.0" : { exitCode: 1, stdout: osvJson([{ name: "lodash", version: "4.0.0", fixed: "4.17.21" }]) }));
    programs.set("trivy", (a) => {
      reportTo(a, "--output", sarif([{ ruleId: "DS002", file: "Dockerfile" }]));
      return "";
    });
    writeFileSync(path.join(root, "local.js"), "x\n");
    const r = await scanRepo(root, Config.parse({ scanners: { rules: ["builtin"] } }), work);
    expect(r.ran.sort()).toEqual(["agent tooling", "app checks", "ci", "eol", "gitleaks", "model files", "osv-scanner", "sast", "trivy"]);
    expect(r.completeTools).toEqual(expect.arrayContaining(["opengrep", "gitleaks", "osv-scanner", "trivy", "levi-ci", "levi-agents", "levi-eol"]));
    expect(r.skipped).toEqual([]);
    expect(r.findings.map((f) => f.file)).not.toContain("local.js");
    expect(r.findings.map((f) => f.tool).sort()).toEqual(["gitleaks", "opengrep", "osv-scanner", "trivy"]);
    expect(ran.find((x) => x.cmd === "trivy")!.args).toContain("misconfig"); // osv-scanner covers dependencies
  });

  it("says why a scanner did not run", async () => {
    const r = await scanRepo(root, cfgWith({ sast: "auto", secrets: true, sca: true, trivy: true, cryptogrep: { enabled: true }, ghSecure: true }), work);
    const why = Object.fromEntries(r.skipped.map((s) => [s.scanner, s.reason]));
    expect(why).toMatchObject({ sast: "no opengrep/semgrep on PATH", gitleaks: "gitleaks not on PATH", "osv-scanner": "osv-scanner not on PATH", trivy: "trivy not on PATH" });
    expect(Object.keys(why)).toEqual(expect.arrayContaining(["cryptogrep", "gh-secure"]));
    expect(r.completeTools).toEqual([]);
  });

  it("removes its scratch directory", async () => {
    programs.set("trivy", (a) => {
      expect(existsSync(path.dirname(a[a.indexOf("--output") + 1]!))).toBe(true);
      return { exitCode: 2 };
    });
    const r = await scanRepo(root, cfgWith({ trivy: true }), work);
    expect(r.skipped[0]!.reason).toBe("trivy produced no SARIF (exit 2)");
    expect(ran.find((x) => x.cmd === "trivy")!.args).toContain("vuln,misconfig");
    expect(existsSync(path.dirname(ran.find((x) => x.cmd === "trivy")!.args[5]!))).toBe(false);
  });
});

describe("SAST", () => {
  const sast = (rules: string[], extra = {}) => scanRepo(root, cfgWith({ sast: "auto", rules, ...extra }), work);

  it("scans the scripts in PHP files, too, and reports them there", async () => {
    write(root, { "page.php": "<p>\n<script>\nel.innerHTML = location.hash\n</script>" });
    let script = "";
    programs.set("opengrep", (args, { cwd }) => {
      if (!args.includes("--no-git-ignore")) return sarif([]);
      script = readFileSync(path.join(cwd!, "page.php.0.js"), "utf8");
      return sarif([{ ruleId: "xss", file: "page.php.0.js", line: 3 }]);
    });
    const full = (await sast(["builtin"])).findings;
    expect(full).toMatchObject([{ ruleId: "xss", file: "page.php", line: 3 }]);
    expect(script.split("\n")[2]).toBe("el.innerHTML = location.hash");
    // After a fix, only that file is scanned: the same finding must have the same fingerprint.
    const cfg = cfgWith({ sast: "auto", rules: ["builtin"] });
    expect((await rescanFiles(root, cfg, work, ["page.php"])).findings.map((f) => f.fingerprint)).toEqual(full.map((f) => f.fingerprint));
    ran.length = 0;
    await rescanFiles(root, cfg, work, ["src/db.js"]);
    expect(ran.filter((x) => x.cmd === "opengrep")).toHaveLength(1);
  });

  const PACK = "rules:\n- id: x\n  pattern: eval(...)\n";
  const JSON_PACK = '{"rules":[{"id":"x","pattern":"eval(...)"}]}'; // what the registry sends to Node
  const registry = () => path.join(rulesHome(), "levi-registry");
  const configs = () => ran.filter((x) => x.cmd === "opengrep").map((x) => x.args[x.args.indexOf("--config") + 1]!);

  for (const bin of ["opengrep", "semgrep"])
    it(`gives ${bin} a saved copy of a registry pack, and excludes`, async () => {
      const urls = stubFetch([[/semgrep\.dev\/c\/p\/default$/, bin === "semgrep" ? JSON_PACK : PACK]]);
      programs.set(bin, () => sarif([{ ruleId: "home.me.levi.rules.levi-registry.python.sqli.sqli" }]));
      const r = await sast(["p/default"], { exclude: ["dist"] });
      expect(r.findings).toMatchObject([{ ruleId: "python.sqli.sqli", rulePack: "p/default" }]);
      expect(r.completeTools).toEqual([bin]);
      const { args } = ran.find((x) => x.cmd === bin)!;
      expect(args).toEqual(expect.arrayContaining(["--exclude", "dist"]));
      expect(args.includes("--metrics=off")).toBe(bin === "semgrep");
      expect(readFileSync(args[args.indexOf("--config") + 1]!, "utf8")).toBe(bin === "semgrep" ? JSON_PACK : PACK);
      await sast(["p/default"]);
      expect(urls.length).toBeLessThanOrEqual(1); // once a week
      rmSync(rulesHome(), { recursive: true, force: true });
    });

  it("leaves the download to Semgrep's snap, which cannot read the copy", async () => {
    const urls = stubFetch([]);
    programs.set("semgrep", () => sarif([]));
    vi.spyOn(exec, "which").mockImplementation(async (c) => (c === "semgrep" ? "/snap/bin/semgrep" : null));
    await sast(["p/default"]);
    expect(ran.find((x) => x.cmd === "semgrep")!.args).toContain("p/default");
    expect(urls).toEqual([]);
  });

  it("checks a fix with the rules of the project's last scan, also after a new download", async () => {
    programs.set("opengrep", () => sarif([]));
    stubFetch([[/p\/default/, PACK]]);
    await sast(["p/default"]);
    const meta = path.join(registry(), "p-default.json");
    writeFileSync(meta, JSON.stringify({ ...(JSON.parse(readFileSync(meta, "utf8")) as object), at: 0 }));
    stubFetch([[/p\/default/, `${PACK}  message: new\n`]]);
    const other = levi(repo({ "a.js": "" }));
    await scanRepo(other.root, cfgWith({ sast: "auto", rules: ["p/default"] }), other.workDir);
    await rescanFiles(root, cfgWith({ sast: "auto", rules: ["p/default"] }), work, ["src/db.js"]);
    const [first, second, again] = configs();
    expect(second).not.toBe(first);
    expect(again).toBe(first);
    // The registry is down when a new copy is due: the old one still works, and the scan counts.
    writeFileSync(meta, JSON.stringify({ ...(JSON.parse(readFileSync(meta, "utf8")) as object), at: 0 }));
    stubFetch([]);
    expect((await sast(["p/default"])).completeTools).toEqual(["opengrep"]);
    expect(io.err()).toContain("p/default: no new copy");
    rmSync(rulesHome(), { recursive: true, force: true });
  });

  it("says what was missed when a pack cannot be downloaded, and runs the others", async () => {
    programs.set("opengrep", () => sarif([{ ruleId: "sqli" }]));
    for (const reply of [503, "<html>", { rules: [] }, "{oops", new Error("offline")]) {
      stubFetch([[/p\/default/, reply]]);
      const r = await sast(["builtin", "p/default"]);
      expect(r.findings).toHaveLength(1);
      expect(r.completeTools).toEqual([]); // nothing may be marked fixed
      expect(r.skipped[0]).toMatchObject({ scanner: "sast (partly)", reason: expect.stringContaining("p/default: could not download it") });
    }
  });

  it("does not send the project's address for automatic rules", async () => {
    programs.set("opengrep", () => sarif([]));
    expect((await sast(["auto"])).skipped[0]!.reason).toBe("opengrep: no usable rules configured");
    expect(io.err()).toContain('"auto" is skipped');
  });

  it("uses an installed pack, and never a folder of that name in the repository", async () => {
    programs.set("opengrep", () => sarif([]));
    write(root, { "opengrep-rules/python/security/x.yaml": "rules: []" });
    const before = await sast(["builtin", "opengrep-rules"]);
    expect(before.missingPacks).toEqual(["opengrep-rules"]);
    expect(before.completeTools).toEqual(["opengrep"]);
    expect(configs()).toHaveLength(1);
    const dir = path.join(rulesHome(), "opengrep-rules", RULE_PACKS[0]!.commit);
    write(dir, { "levi-rules.json": "{}" });
    ran.length = 0;
    expect((await sast(["opengrep-rules"])).missingPacks).toEqual([]);
    expect(configs()).toEqual([path.join(dir, "levi-rules.json")]);
    rmSync(rulesHome(), { recursive: true, force: true });
  });

  it("keeps a secret's text out of findings of the community rules", async () => {
    programs.set("opengrep", () => sarif([{ ruleId: "generic.secrets.security.detected-key.detected-key", text: "found hunter2", snippet: "key = hunter2" }]));
    const r = await sast(["builtin"]);
    expect(r.findings).toHaveLength(1);
    expect(JSON.stringify(r.findings)).not.toContain("hunter2");
  });

  it("does not call a finding fixed when its pack is not installed", async () => {
    const f = { ...parseSarif(JSON.parse(sarif([{ ruleId: "a.b" }])) as never, root, "opengrep")[0]!, rulePack: "opengrep-rules" };
    const ledger = levi(root).ledger();
    const opts = { cfg: cfgWith({}), project: null, suppressions: { version: 1 as const, suppressions: [] }, root, completeTools: ["opengrep"] };
    await mergeScan(ledger, [f], opts);
    expect((await mergeScan(ledger, [], { ...opts, missingPacks: ["opengrep-rules"] })).fixed).toBe(0);
    expect((await mergeScan(ledger, [], { ...opts, missingPacks: [] })).fixed).toBe(1);
  });

  it("keeps the findings of the packs that worked", async () => {
    programs.set("semgrep", (a) => {
      if (a.includes("a.yaml")) return sarif([{ ruleId: "sqli" }]);
      if (a.includes("b.yaml"))
        return { exitCode: 7, stdout: sarif([], { invocations: [{ executionSuccessful: false, toolExecutionNotifications: [{ level: "error", message: { text: "invalid rule" } }] }] }) };
      if (a.includes("c.yaml")) return { exitCode: 2, stdout: "{oops", stderr: "one\ntwo" };
      return { exitCode: 2, stdout: sarif([]), stderr: "config missing" };
    });
    const r = await sast(["a.yaml", "b.yaml", "c.yaml", "builtin"]);
    expect(r.ran).toEqual(["sast"]);
    expect(r.completeTools).toEqual([]); // partly failed: nothing may be marked fixed
    expect(r.skipped[0]!.reason).toBe("b.yaml: exit 7: invalid rule; c.yaml: no SARIF (exit 2): one two; builtin: exit 2: config missing");
  });
});

describe("gitleaks", () => {
  it("falls back to the old command line and reads visible files only", async () => {
    let tree: { ignored: boolean; code: boolean } | undefined;
    programs.set("gitleaks", (a, o) => {
      if (a[0] === "dir") return { exitCode: 1, stderr: 'unknown command "dir"' };
      tree = { ignored: existsSync(path.join(o.cwd!, "local.js")), code: existsSync(path.join(o.cwd!, "src/db.js")) };
      reportTo(a, "--report-path", sarif([]));
      return "";
    });
    writeFileSync(path.join(root, "local.js"), "secret\n");
    const r = await scanRepo(root, cfgWith({ secrets: true }), work);
    expect(tree).toEqual({ ignored: false, code: true });
    expect(r.completeTools).toEqual(["gitleaks"]);
  });

  it("reports a run without a report", async () => {
    programs.set("gitleaks", (a) => {
      reportTo(a, "--report-path", "");
      return { exitCode: 3 };
    });
    expect((await scanRepo(root, cfgWith({ secrets: true }), work)).skipped[0]!.reason).toBe("gitleaks produced no SARIF (exit 3)");
  });
});

describe("osv-scanner", () => {
  const osv = (version: string, reply: Parameters<typeof programs.set>[1]) => programs.set("osv-scanner", (a, o) => (a[0] === "--version" ? version : reply(a, o)));

  it("uses the command line of its version", async () => {
    osv("osv-scanner version: 1.9.0", () => osvJson([{ name: "a", version: "1.0.0", fixed: "1.0.1" }]));
    expect(await rescanDependencies(root)).toHaveLength(1);
    expect(ran.at(-1)!.args).toEqual(["--format", "json", "-r", "."]);
    osv("", () => ({ exitCode: 128 }));
    expect(await rescanDependencies(root)).toEqual([]);
    expect(ran.at(-1)!.args[0]).toBe("scan");
  });

  it("leaves out the inventory that levi wrote itself", async () => {
    osv("2.0.0", () =>
      osvJson([
        { name: "old", version: "1.0.0", lock: ".levi/sbom.cdx.json" },
        { name: "now", version: "1.0.0", lock: "package-lock.json" },
      ]),
    );
    expect((await rescanDependencies(root)).map((f) => f.file)).toEqual(["package-lock.json"]);
  });

  it("does not apply the main checkout's ignore rules inside a worktree", async () => {
    const wt = path.join(tmp(), "wt");
    git(root, "worktree", "add", "-q", wt);
    osv("2.0.0", () => ({ exitCode: 128 }));
    await rescanDependencies(wt);
    expect(ran.at(-1)!.args).toContain("--no-ignore");
  });

  it("notes unreadable output", async () => {
    osv("2.0.0", () => ({ exitCode: 127, stderr: "crash" }));
    expect((await scanRepo(root, cfgWith({ sca: true }), work)).skipped[0]!.reason).toBe("osv-scanner gave no JSON (exit 127): crash");
    osv("2.0.0", () => "{nope");
    expect((await scanRepo(root, cfgWith({ sca: true }), work)).skipped[0]!.reason).toMatch(/^osv-scanner JSON parse failed/);
  });
});

describe("CI and agent configuration", () => {
  const workflow = "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: actions/checkout@v4\n      - uses: other/thing@v1\n";

  it("uses zizmor's findings, except what GitHub's lock file pins", async () => {
    write(root, {
      ".github/workflows/ci.yml": workflow,
      ".github/workflows/actions.lock": `workflows: {.github/workflows/ci.yml: ["actions/checkout@v4"]}\ndependencies: {"actions/checkout@v4": {commit: ${"a".repeat(40)}}}\n`,
    });
    programs.set("zizmor", () =>
      sarif([
        { ruleId: "zizmor/unpinned-uses", file: ".github/workflows/ci.yml", line: 7 },
        { ruleId: "zizmor/unpinned-uses", file: ".github/workflows/ci.yml", line: 8 },
        { ruleId: "zizmor/unpinned-uses", file: ".github/workflows/ci.yml", line: 99, snippet: "gone" },
        { ruleId: "zizmor/template-injection", file: ".github/workflows/ci.yml", line: 5 },
      ]),
    );
    const r = await scanRepo(root, cfgWith({ ci: true }), work);
    expect(r.completeTools).toEqual(["levi-ci", "zizmor"]);
    const z = r.findings.filter((f) => f.tool === "zizmor");
    expect(z.map((f) => f.line).sort((a, b) => a! - b!)).toEqual([5, 8, 99]); // line 7 is pinned by the lock file
    expect(z.every((f) => f.owaspTop10.length > 0)).toBe(true);
  });

  it("keeps all of zizmor's findings without a lock file", async () => {
    write(root, { ".github/workflows/ci.yml": workflow });
    programs.set("zizmor", () => sarif([{ ruleId: "zizmor/unpinned-uses", file: ".github/workflows/ci.yml", line: 7 }]));
    expect((await scanRepo(root, cfgWith({ ci: true }), work)).findings.map((f) => f.line)).toContain(7);
  });

  it("falls back to the built-in rules when zizmor fails", async () => {
    write(root, { ".github/workflows/ci.yml": workflow });
    programs.set("zizmor", () => ({ exitCode: 1, stdout: "" }));
    const r = await scanRepo(root, cfgWith({ ci: true }), work);
    expect(r.skipped).toEqual([{ scanner: "ci (partly)", reason: "zizmor produced no SARIF (exit 1); used built-in GitHub Actions rules" }]);
    expect(r.findings.some((f) => f.ruleId === "ci.gha.unpinned-action")).toBe(true);
  });

  it("writes an inventory of what the repository tells agents to load", async () => {
    write(root, { ".mcp.json": JSON.stringify({ mcpServers: { x: { command: "npx", args: ["-y", "some-server"] } } }) });
    const r = await scanRepo(root, cfgWith({ agentTooling: true }), work);
    expect(r.completeTools).toEqual(["levi-agents"]);
    expect(readFileSync(path.join(root, ".levi", "private", "reports", "agent-tooling.json"), "utf8")).toContain('"kind": "mcp-server"');
  });
});

describe("re-scanning files after a fix", () => {
  it("checks the given files and says which scanners failed", async () => {
    const cfg = Config.parse({ scanners: { rules: ["builtin"] } });
    expect(await rescanFiles(root, cfg, work, ["gone.js"])).toEqual({ findings: [], failed: [] });
    programs.set("opengrep", () => ({ exitCode: 2, stderr: "bad" }));
    const r = await rescanFiles(root, cfg, work, ["src/db.js"]);
    expect(r.failed).toEqual([
      { tool: "opengrep", reason: "builtin: no SARIF (exit 2): bad", configs: ["builtin"] },
      { tool: "gitleaks", reason: "gitleaks not on PATH" },
    ]);
    programs.set("opengrep", () => sarif([{ ruleId: "sqli" }]));
    const again = await rescanFiles(
      root,
      Config.parse({ scanners: { rules: ["builtin"], secrets: false, ci: false, agentTooling: false, appChecks: false, modelFiles: false, respectGitignore: false } }),
      work,
      ["src/db.js"],
    );
    expect(again.failed).toEqual([]);
    expect(again.findings).toHaveLength(1);
  });
});
