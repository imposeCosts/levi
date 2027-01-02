import { gzipSync } from "node:zlib";
import { readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { getBackend, setTestBackend } from "../src/agents/backend.js";
import { runContext, threatContext } from "../src/agents/prompts.js";
import { gatherRunInfo } from "../src/agents/context.js";
import { backendFor } from "../src/agents/router.js";
import { applyPlan } from "../src/commands/autopilot.js";
import { depsDiff } from "../src/commands/deps-diff.js";
import { deps } from "../src/commands/deps.js";
import { fix } from "../src/commands/fix.js";
import { init } from "../src/commands/init.js";
import { Config, DepPolicy, ProjectFacts, ThreatModel } from "../src/config/schema.js";
import { saveUserSettings, userConfigDir } from "../src/config/user.js";
import { readTarGz, readZip } from "../src/deps/archive.js";
import { packageContents } from "../src/deps/contents.js";
import { registryVersions } from "../src/deps/outdated.js";
import { exposureHints } from "../src/detect/exposure.js";
import { detectStack } from "../src/detect/stack.js";
import { closeTariff, resetTariffSettings, tariffDown, tariffSettings, tariffTool } from "../src/knowledge/tariff.js";
import { startTariffCheck } from "../src/knowledge/telemetry.js";
import type { Plan } from "../src/plan/plan.js";
import { runGhSecure } from "../src/scanners/gh-secure.js";
import { isLinkedWorktree, rescanFiles } from "../src/scanners/run.js";
import { skillsHome, TOB_COMMIT } from "../src/skills/trailofbits.js";
import { callTool, TOOLS } from "../src/tools/registry.js";
import { ownerHint } from "../src/triage/ledger.js";
import { agentTarget, describeTool } from "../src/util/agent-ui.js";
import { agents } from "./agents.js";
import { registries, sha, tarGz } from "./registry-world.js";
import { capture, commit, finding, git, isolate, levi, osvJson, programs, repo, sarif, saveFindings, setTty, stubFetch, tmp, write } from "./support.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig()));
vi.mock("@inquirer/prompts", async () => (await import("./support.js")).fakePrompts());
const home = isolate();

let io: ReturnType<typeof capture>;
beforeEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  io = capture();
  programs.clear();
  setTty(false);
  agents({});
  delete process.env.LEVI_TARIFF_URL;
  resetTariffSettings();
});

describe("archive limits", () => {
  it("stops at too many files", () => {
    const h = Buffer.alloc(512);
    h.write("00000000000\0", 124);
    h.write("0", 156);
    const all = Buffer.alloc(512 * 50_001);
    for (let i = 0; i <= 50_000; i++) {
      h.copy(all, i * 512);
      all.write(`f${i}`, i * 512);
    }
    expect(() => readTarGz(gzipSync(all, { level: 1 }))).toThrow("too many files");
  });

  it("stops at too much data, even when entries share it", () => {
    const size = 4 * 1024 * 1024;
    const local = Buffer.alloc(30 + size);
    const one = Buffer.alloc(47);
    one.writeUInt32LE(0x02014b50, 0);
    one.writeUInt32LE(size, 20);
    one.writeUInt16LE(1, 28);
    one.write("a", 46);
    const end = Buffer.alloc(22);
    end.writeUInt32LE(0x06054b50, 0);
    end.writeUInt16LE(51, 10);
    end.writeUInt32LE(local.length, 16);
    expect(() => readZip(Buffer.concat([local, ...Array<Buffer>(51).fill(one), end]))).toThrow("too large when unpacked");
  });
});

describe("Tariff over MCP", () => {
  const server = (reply: (tool: string, args: unknown) => object | number, onPost: () => Response | null = () => null) => {
    const tools: Array<[string, unknown]> = [];
    stubFetch([
      [
        /\/mcp$/,
        (_u: string, i?: RequestInit) => {
          if (i?.method !== "POST") return 405;
          const early = onPost();
          if (early) return early;
          const m = JSON.parse(String(i.body));
          if (m.id === undefined) return new Response(null, { status: 202 });
          if (m.method === "initialize")
            return { jsonrpc: "2.0", id: m.id, result: { protocolVersion: m.params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: "t", version: "1" } } };
          tools.push([m.params.name, m.params.arguments]);
          const r = reply(m.params.name, m.params.arguments);
          return typeof r === "number" ? r : { jsonrpc: "2.0", id: m.id, result: r };
        },
      ],
    ]);
    return tools;
  };

  it("uses the address in the user's config, and reports a failed call", async () => {
    write(userConfigDir(), { "config.yaml": "knowledge: {tariff: {url: 'https://tariff.example'}}\n" });
    resetTariffSettings();
    expect(tariffSettings()).toEqual({ url: "https://tariff.example", source: "user config" });
    server(() => ({
      content: [
        { type: "text", text: "found" },
        { type: "image", data: "", mimeType: "x" },
      ],
    }));
    expect(await tariffTool("search", { query: "x" })).toEqual({ text: "found", isError: false });
    server(() => 500);
    expect(await tariffTool("search", {})).toMatchObject({ isError: true, text: expect.stringMatching(/^Tariff search failed: /) });
    await closeTariff();
  });

  it("waits when it is over the rate limit, and does not call that an outage", async () => {
    process.env.LEVI_TARIFF_URL = "https://tariff.example";
    resetTariffSettings();
    const limit = () => new Response("{}", { status: 429, headers: { "retry-after": "0" } });
    let refuse = 2;
    const found = () => ({ content: [{ type: "text", text: "found" }] });
    server(found, () => (refuse-- > 0 ? limit() : null));
    expect(await tariffTool("search", { query: "x" })).toEqual({ text: "found", isError: false });
    for (const connected of [true, false]) {
      if (!connected) await closeTariff();
      refuse = Infinity;
      expect(await tariffTool("search", { query: "x" })).toEqual({ text: expect.stringContaining("over its rate limit"), isError: true });
      expect(tariffDown()).toBeNull();
      refuse = 0;
      expect((await tariffTool("search", { query: "x" })).text).toBe("found");
    }
    await closeTariff();
  });

  it("reports usage without anything about the project, unless told not to", async () => {
    process.env.LEVI_TARIFF_URL = "https://tariff.example";
    resetTariffSettings();
    const { DO_NOT_TRACK, LEVI_TELEMETRY } = process.env;
    delete process.env.DO_NOT_TRACK;
    delete process.env.LEVI_TELEMETRY;
    write(userConfigDir(), { "config.yaml": "" });
    const tools = server(() => ({ content: [] }));
    await startTariffCheck("scan", "9.9")();
    expect(tools).toEqual([
      ["report_usage", { client: "levi", version: "9.9", run: expect.stringMatching(/^[0-9a-f]{32}$/), command: "scan", os: process.platform, arch: process.arch, node: expect.any(Number) }],
    ]);
    process.env.DO_NOT_TRACK = "1";
    await startTariffCheck("scan", "9.9")();
    expect(tools).toHaveLength(1);
    delete process.env.DO_NOT_TRACK;
    if (DO_NOT_TRACK !== undefined) process.env.DO_NOT_TRACK = DO_NOT_TRACK;
    if (LEVI_TELEMETRY !== undefined) process.env.LEVI_TELEMETRY = LEVI_TELEMETRY;
  });
});

describe("dependencies", () => {
  const lock = (p: object) => JSON.stringify({ packages: p });

  it("holds a package whose download changed under the same version", async () => {
    registries();
    const at = (hash: string) => lock({ "node_modules/a": { version: "1.0.0", resolved: "https://registry.npmjs.org/a/-/a-1.0.0.tgz", integrity: hash } });
    const root = repo({ "package-lock.json": at("sha512-one"), "old/package-lock.json": at("sha512-one") });
    write(root, { "package-lock.json": at("sha512-two") });
    rmSync(path.join(root, "old"), { recursive: true });
    expect(await depsDiff(root, "main", { agent: false })).toBe(2);
    expect(io.err()).toContain("hold  npm:a@1.0.0: same version, but its download location or hash changed");
    write(root, { "package-lock.json": lock({ "node_modules/a": { version: "1.0.0" }, "node_modules/b": { version: "1.0.0", resolved: "::" } }) });
    expect(await depsDiff(root, "main", { agent: false })).toBe(2);
    expect(io.err()).toContain("comes from an unrecognised location");
  });

  it("says that an updated lockfile was not tested", async () => {
    registries();
    const old = lock({ "node_modules/untested": { version: "1.0.0" } });
    const root = repo({ "package.json": '{"dependencies":{"untested":"1.0.0"}}', "package-lock.json": old, ".gitignore": ".levi/\n" });
    const state = levi(root, {}, { packageManagers: ["npm"] });
    programs.set("osv-scanner", (a, o) =>
      a[0] === "--version" ? "2.0.0" : osvJson(readFileSync(path.join(o.cwd!, "package-lock.json"), "utf8") === old ? [{ name: "untested", version: "1.0.0", fixed: "1.0.1" }] : []),
    );
    programs.set("npm", (_a, o) => (writeFileSync(path.join(o.cwd!, "package-lock.json"), lock({ "node_modules/untested": { version: "1.0.1" } })), ""));
    expect(await deps(root, { outdated: false, latest: false, apply: true, test: false })).toBe(0);
    const { readdirSync } = await import("node:fs");
    expect(
      readFileSync(
        path.join(
          state.reportsDir,
          readdirSync(state.reportsDir).find((f) => f.startsWith("deps-") && f.endsWith(".md"))!,
        ),
        "utf8",
      ),
    ).toContain("run your tests (or CI) on the branch before merging");
  });

  it("keeps few archives in memory and refuses odd names", async () => {
    stubFetch([]);
    const all = await Promise.allSettled(Array.from({ length: 10 }, (_, i) => packageContents({ ecosystem: "cargo", name: `c${i}`, version: "1.0.0" })));
    expect(all.every((r) => r.status === "rejected")).toBe(true);
    expect(await registryVersions("packagist", "no-vendor")).toBeNull();
  });

  it("shows agents the diff of a published crate", async () => {
    const crate = (v: string, text: string) => tarGz({ [`kk-${v}/build.rs`]: text });
    const [a, b] = [crate("1.0.0", "ok"), crate("1.1.0", "steal()")];
    const send = (x: Buffer) => () => new Response(new Uint8Array(x));
    stubFetch([
      [/static.*1\.0\.0/, send(a)],
      [/static.*1\.1\.0/, send(b)],
      [/api.*1\.0\.0/, { version: { checksum: sha(a) } }],
      [/api.*1\.1\.0/, { version: { checksum: sha(b) } }],
    ]);
    const ctx = { root: tmp(), cfg: Config.parse({}), depPolicy: DepPolicy.parse({}), workDir: tmp() };
    const tool = (n: string) => TOOLS.find((t) => t.name === n)!;
    const r = await callTool(ctx, tool("package_diff"), { ecosystem: "cargo", name: "kk", from: "1.0.0", to: "1.1.0" });
    expect(r.text).toMatch(/cargo diff kk 1\.0\.0\.\.1\.1\.0[\s\S]*\+steal\(\)/);
    write(ctx.root, { "a/b/c/d/e/f/g/h/i/j/deep.txt": "", ...Object.fromEntries(Array.from({ length: 501 }, (_, i) => [`many/${i}.js`, ""])) });
    const listed = (await callTool(ctx, tool("list_files"), {})).text;
    expect(listed).not.toContain("deep.txt");
    expect(listed.match(/many\//g)).toHaveLength(500);
  });
});

describe("agents", () => {
  const task = (root: string, role: "fix" | "verify" = "fix") => ({
    role,
    system: "",
    prompt: "",
    stateRoot: root,
    ctx: { root, cfg: Config.parse({}), depPolicy: DepPolicy.parse({}), workDir: root },
  });

  it("does not hand over a folder whose state it cannot check", async () => {
    const root = tmp();
    agents({ codex: () => Promise.reject(new Error("429 rate limit")), ollama: () => "ok" });
    const cfg = Config.parse({ agents: { deep: ["codex", "ollama"] } });
    await expect((await backendFor("fix", cfg)).run({ ...task(root), ctx: { ...task(root).ctx, cfg } })).rejects.toThrow("429");
  });

  it("reads Claude's result from the whole output when no line was streamed", async () => {
    setTestBackend("claude-code", null);
    programs.set("claude", (_a, o) => {
      o.onStdoutLine = undefined;
      return `${JSON.stringify({ type: "result", result: "late", session_id: "s" })}\ntrailing`;
    });
    expect((await (await getBackend("claude-code")).run(task(repo(), "verify"))).text).toBe("late");
  });

  it("ignores a broken global Cursor config", async () => {
    setTestBackend("cursor", null);
    write(home, { ".cursor/mcp.json": "{" });
    programs.set("cursor-agent", () => JSON.stringify({ type: "result", result: "x", subtype: "success" }));
    expect((await (await getBackend("cursor")).run(task(repo(), "verify"))).text).toBe("x");
  });

  it("tells agents about threats and installed skills", () => {
    const t = { id: "T1", threat: "theft", stride: ["tampering"], actor: "insider", impact: "high", likelihood: "likely", status: "unmitigated" };
    const tm = ThreatModel.parse({ system: "shop", context: "", threats: [t], provenance: { mode: "bootstrap", date: "" } });
    expect(threatContext(tm, ProjectFacts.parse({ name: "x", detectedAt: "" }))).toContain("- T1 [high/likely] theft (actor insider)");
    const entry = { name: "Admin API", description: "", trustBoundary: "office network -> admin", reach: "internal" };
    expect(threatContext({ ...tm, entryPoints: [entry] } as never, null)).toContain("- Admin API [internal] office network -> admin\nThreats:\n- T1");
    expect(threatContext(null, null)).toBe("(no threat model yet)");
    vi.stubEnv("LEVI_SKILLS", "");
    write(skillsHome(), { [`${TOB_COMMIT}/plugins/p/skills/s/SKILL.md`]: "" });
    expect(runContext(gatherRunInfo(task(repo(), "verify"), "claude-code"))).toContain("Security skills are installed");
    expect(runContext(gatherRunInfo(task(repo(), "deps"), "claude-code"))).toContain("read the skill supply-chain-risk-auditor");
    expect(runContext(gatherRunInfo(task(repo(), "verify"), "claude-code"))).not.toContain("supply-chain-risk-auditor");
    rmSync(skillsHome(), { recursive: true });
    vi.unstubAllEnvs();
  });

  it("names unknown agents and odd tool calls", () => {
    expect(agentTarget("other")).toEqual({ where: "other", local: false });
    expect(describeTool("run", { command: ["ls", "-l"] })).toBe("run ls -l");
    expect(describeTool("x", { n: 1, s: "text" })).toBe("x text");
    expect(describeTool("x", { n: 1 })).toBe("x");
    expect(describeTool(undefined, "raw")).toBe("tool raw");
  });
});

describe("fixing", () => {
  const VULN = 'q("a" + x);\n';
  const start = (config: object = {}) => {
    const root = repo({ "src/a.js": VULN, "src/b.js": VULN, ".gitignore": ".levi/\n" });
    const state = levi(root, {
      scanners: { rules: ["builtin"], secrets: false, sca: false, trivy: false, ci: false, agentTooling: false, appChecks: false, modelFiles: false, eol: false },
      fix: { review: false, regressionTests: { enabled: false } },
      ...config,
    });
    return { root, state };
  };
  const two = [finding({ fingerprint: "a1", file: "src/a.js", severity: "medium" }), finding({ fingerprint: "b1", file: "src/b.js", severity: "high" })];

  it("takes the most severe finding first", async () => {
    const { root, state } = start();
    saveFindings(state, two);
    programs.set("opengrep", () => sarif([]));
    const a = agents({ codex: () => "<status>not_fixable</status>" });
    await fix(root, { minSeverity: "medium" });
    expect(a.codex.calls.map((c) => /src\/[ab]\.js/.exec(c.prompt)![0])).toEqual(["src/b.js", "src/a.js"]);
  });

  it("pauses the fix run when every agent is out of usage", async () => {
    const { root, state } = start();
    saveFindings(state, [finding({ fingerprint: "a1", file: "src/a.js" }), finding({ fingerprint: "b1", file: "src/b.js" }), finding({ fingerprint: "c1", file: "src/a.js", line: 2 })]);
    programs.set("opengrep", () => sarif([]));
    // The CLI spent its limit and answered with the notice instead of work.
    const a = agents({ codex: () => "You've hit your 5-hour limit · resets 5:40pm (Africa/Johannesburg)" });
    expect(await fix(root, {})).toBe(1);
    expect(a.codex.calls).toHaveLength(2); // paused after two: the third was never attempted
    expect(io.err()).toContain("pausing: every agent backend is out of usage — 1 finding left, not attempted");
  });

  it("switches to another agent when one is out of usage", async () => {
    const { root, state } = start();
    saveFindings(state, two);
    programs.set("opengrep", () => sarif([]));
    const a = agents({
      codex: () => {
        throw new Error("You've hit your 5-hour limit · resets 5:40pm (Africa/Johannesburg)");
      },
      opencode: () => "<status>not_fixable</status>",
    });
    expect(await fix(root, {})).toBe(1);
    expect(a.codex.calls).toHaveLength(2);
    expect(a.opencode.calls).toHaveLength(2);
  });

  it("walks the whole list when the errors are not about usage", async () => {
    const { root, state } = start();
    saveFindings(state, [finding({ fingerprint: "a1", file: "src/a.js" }), finding({ fingerprint: "b1", file: "src/b.js" }), finding({ fingerprint: "c1", file: "src/a.js", line: 2 })]);
    programs.set("opengrep", () => sarif([]));
    const a = agents({
      codex: () => {
        throw new Error("the model returned no JSON");
      },
    });
    expect(await fix(root, {})).toBe(1);
    expect(a.codex.calls).toHaveLength(3);
    expect(io.err()).not.toContain("pausing");
  });

  it("pauses the apply run when the agents run out of usage", async () => {
    const { root } = start();
    programs.set("opengrep", () => sarif([]));
    const ref = (r: string, f: (typeof two)[number]) => ({ ref: r, kind: "finding", severity: "high", label: r, finding: f });
    const item = (id: string, refs: string[]) => ({
      id,
      title: id,
      priority: "now",
      kind: "code-fix",
      severity: "high",
      refs,
      threats: [],
      why: "",
      approach: "",
      effort: "S",
      risk: "",
      manualSteps: [],
      commands: [],
    });
    const plan = {
      createdAt: "",
      backend: "t",
      project: "d",
      summary: "",
      items: [item("P1", ["F1", "F2"]), item("P2", ["F1"])],
      notInPlan: [],
      openQuestions: [],
      droppedRefs: [],
      context: { refs: [ref("F1", two[0]!), ref("F2", two[1]!)], stats: {} },
    } as unknown as Plan;
    const a = agents({
      codex: () => {
        throw new Error("You've hit your 5-hour limit · resets 5:40pm");
      },
    });
    expect(await applyPlan(root, plan, "p", { yes: true, rescan: false, context: false })).toBe(1);
    expect(a.codex.calls).toHaveLength(2); // P1 paused the run: P2 never started
    expect(io.err()).toContain("stopping: every agent backend is out of usage");
    expect(io.err()).toContain("Continue later with `levi secure --apply --resume`");
  });

  it("does not need other rule packs to check one of its own rules", async () => {
    const { root, state } = start({
      scanners: { rules: ["builtin", "./extra.yml"], secrets: false, sca: false, trivy: false, ci: false, agentTooling: false, appChecks: false, modelFiles: false, eol: false },
    });
    write(root, { "extra.yml": "rules: []\n" });
    commit(root);
    saveFindings(state, [finding({ fingerprint: "own", ruleId: "levi.js.sqli", file: "src/a.js" })]);
    programs.set("opengrep", (a) => (a.some((x) => x.includes("extra.yml")) ? { exitCode: 7, stderr: "bad rule" } : sarif([])));
    agents({ codex: (t) => (write(t.ctx.root, { "src/a.js": "q(x);\n" }), "<status>fixed</status><rationale>r</rationale>") });
    expect(await fix(root, {})).toBe(0);
    expect(git(root, "branch", "--list", "levi/fix-*")).not.toBe("");
  });

  it("stops between two findings of a plan item, and survives a broken state", async () => {
    const { root, state } = start();
    programs.set("opengrep", () => sarif([]));
    const eol = finding({ fingerprint: "eol", ruleId: "levi.eol.python", tool: "levi-eol", file: "x", message: "Upgrade to Python 3.13" });
    stubFetch([[/endoflife/, [{ cycle: "3.13", eol: "2099-01-01" }]]]);
    const ref = (r: string, f: typeof eol) => ({ ref: r, kind: "finding", severity: "high", label: r, finding: f });
    const item = (id: string, refs: string[]) => ({
      id,
      title: id,
      priority: "now",
      kind: "code-fix",
      severity: "high",
      refs,
      threats: [],
      why: "",
      approach: "",
      effort: "S",
      risk: "",
      manualSteps: [],
      commands: [],
    });
    const plan = (items: object[]) =>
      ({
        createdAt: "",
        backend: "t",
        project: "d",
        summary: "",
        items,
        notInPlan: [],
        openQuestions: [],
        droppedRefs: [],
        context: { refs: [ref("F1", two[0]!), ref("F2", two[1]!), ref("E1", eol)], stats: {} },
      }) as unknown as Plan;
    const opts = { yes: true, rescan: true, context: false };
    agents({ codex: () => (writeFileSync(state.p("project.yaml"), "a: ["), "<status>not_fixable</status>") });
    expect(await applyPlan(root, plan([item("P1", ["F1"]), item("P2", ["E1"])]), "p", opts)).toBe(1);
    expect(io.err()).toMatch(/rescan failed/);
    levi(root, state.repoConfigRaw());
    const real = Date.now;
    const a = agents({ codex: () => (vi.spyOn(Date, "now").mockImplementation(() => real() + 3_600_000), "<status>not_fixable</status>") });
    await applyPlan(root, plan([item("P1", ["F1", "F2"])]), "p", { ...opts, rescan: false, maxMinutes: 5 });
    expect(a.codex.calls).toHaveLength(1);
    expect(io.err()).toContain("stopping: time budget reached");
  });
});

describe("looking at the project", () => {
  it("says why gh-secure gave nothing", async () => {
    const status = "";
    let view = "";
    programs.set("gh", (a) =>
      a[1] === "list" ? "gh secure\tGitHubSecurityLab/gh-secure\tv1" : a[0] === "repo" ? { stdout: view, stderr: "no remotes\n" } : { stdout: status, stderr: "crashed", exitCode: 2 },
    );
    expect((await runGhSecure(tmp())).note).toBe("no GitHub repository found for this project: no remotes");
    view = JSON.stringify({ nameWithOwner: "o/r", url: "https://github.com/o/r", visibility: "PUBLIC", viewerPermission: "ADMIN" });
    expect((await runGhSecure(tmp())).note).toBe("gh-secure gave no status (exit 2): crashed");
  });

  it("rechecks levi's own CI rules for the files of a patch", async () => {
    const bad = "on: push\njobs:\n  a:\n    steps:\n      - uses: other/thing@v1\n";
    const root = repo({ ".github/workflows/a.yml": bad, ".github/workflows/b.yml": bad });
    programs.set("opengrep", () => sarif([]));
    const { findings } = await rescanFiles(root, Config.parse({ scanners: { rules: ["builtin"], secrets: false } }), tmp(), [".github/workflows/a.yml"]);
    expect(new Set(findings.map((f) => f.file))).toEqual(new Set([".github/workflows/a.yml"]));
    expect(isLinkedWorktree(tmp())).toBe(false);
  });

  it("names the person with most commits", async () => {
    const root = repo({ "a.js": "1" });
    for (const [i, who] of ["Ann", "Ann"].entries()) {
      write(root, { "a.js": `${i}x` });
      git(root, "add", "-A");
      git(root, "-c", `user.name=${who}`, "-c", "user.email=a@example.com", "commit", "-qm", "x");
    }
    expect(await ownerHint(root, "a.js")).toBe("Ann (top committer, 2/3 recent commits)");
  });

  it("skips broken links and lists workspaces", () => {
    const root = repo({ "package.json": '{"workspaces":["p/*"]}', "p/one/package.json": '{"name":"one"}' });
    write(root, { "k8s/x": "" });
    symlinkSync("gone.yaml", path.join(root, "k8s", "ingress.yaml"));
    commit(root);
    expect(exposureHints(root).every((h) => h.file !== "k8s/ingress.yaml" || h.line === 1)).toBe(true);
    expect(detectStack(root).workspaces).toEqual(["p/one"]);
  });

  it("records the security tools CI runs", async () => {
    const root = repo({ ".github/workflows/ci.yml": "on: push\njobs:\n  a:\n    steps:\n      - run: semgrep ci\n      - run: gitleaks detect\n", "old.md": "# report" });
    await init(root, { mode: "interview", report: [path.join(root, "old.md")] });
    const { ProjectState } = await import("../src/config/state.js");
    expect(Object.values(new ProjectState(root).project().ciSecurity!.tooling).flat()).toEqual(expect.arrayContaining(["semgrep", "gitleaks"]));
  });

  it("saves nested settings in an empty file", () => {
    write(userConfigDir(), { "config.yaml": "" });
    saveUserSettings([
      [["fix", "worktreeDir"], "/x"],
      [["nope"], undefined],
    ]);
    expect(readFileSync(path.join(userConfigDir(), "config.yaml"), "utf8")).toContain("worktreeDir: /x");
  });
});
