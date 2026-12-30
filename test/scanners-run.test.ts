import { existsSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { Config } from "../src/config/schema.js";
import { rescanDependencies, rescanFiles, sastBinary, scanRepo } from "../src/scanners/run.js";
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

  it("skips Semgrep registry rules with opengrep", async () => {
    programs.set("opengrep", () => sarif([]));
    await sast(["builtin", "p/default"]);
    expect(io.err()).not.toContain("skips Semgrep registry rules");
    await sast(["./rules.yaml", "p/default"]);
    expect(io.err()).toContain("opengrep skips Semgrep registry rules (p/default)");
    expect((await sast(["p/default"])).skipped[0]!.reason).toBe("opengrep: no usable rules configured");
  });

  it("passes registry rules and excludes to semgrep", async () => {
    programs.set("semgrep", () => sarif([]));
    await sast(["p/default"], { exclude: ["dist"] });
    const { args } = ran.find((x) => x.cmd === "semgrep")!;
    expect(args).toEqual(expect.arrayContaining(["p/default", "--metrics=off", "--exclude", "dist"]));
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
