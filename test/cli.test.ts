import { appendFileSync, readdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { capture, finding, isolate, levi, saveFindings, setTty, tmp, write } from "./support.js";

isolate();

// The CLI parses process.argv when it is loaded, so each run loads it afresh with the commands replaced.
const calls: Array<{ name: string; args: unknown[] }> = [];
let behave: (name: string) => unknown = () => 0;
const stub =
  (name: string) =>
  async (...args: unknown[]) => {
    calls.push({ name, args });
    return behave(name);
  };
for (const [file, names] of Object.entries({
  "commands/doctor": ["doctor"],
  "commands/setup": ["setup"],
  "commands/init": ["init"],
  "commands/secure": ["secure"],
  "commands/upgrade": ["upgrade"],
  "commands/scan": ["scan"],
  "commands/chat": ["chat"],
  "commands/fix": ["fix"],
  "commands/pr": ["pr"],
  "commands/deps": ["deps", "depsCheck"],
  "commands/deps-diff": ["depsDiff"],
  "commands/deps-install": ["depsInstall"],
  "commands/deps-search": ["depsSearch", "depsSbom"],
  "commands/dependabot": ["dependabot"],
  "deps/sbom-sign": ["signSbom", "verifySbom"],
  "commands/logs": ["logs"],
  "context/pack": ["writeContextPack"],
  "mcp/server": ["startMcpServer"],
}))
  vi.doMock(`../src/${file}.js`, () => Object.fromEntries(names.map((n) => [n, stub(n)])));

const argv = process.argv;
let root: string;
let io: ReturnType<typeof capture>;
let written = "";
const load = (args: string[]) => {
  vi.resetModules();
  process.argv = ["node", "levi", "-C", root, ...args];
  return import("../src/cli.js");
};
async function cli(...args: string[]): Promise<number | undefined> {
  process.exitCode = undefined;
  try {
    await load(args);
  } catch (e) {
    if (!/^exit \d$/.test((e as Error).message)) throw e;
    return Number((e as Error).message.slice(5));
  }
  return process.exitCode as number | undefined;
}

beforeEach(() => {
  vi.restoreAllMocks();
  io = capture();
  written = "";
  for (const s of [process.stdout, process.stderr]) vi.spyOn(s, "write").mockImplementation((t) => ((written += String(t)), true));
  vi.spyOn(process, "exit").mockImplementation((c) => {
    throw new Error(`exit ${c ?? 0}`);
  });
  calls.length = 0;
  behave = () => 0;
  root = tmp();
  delete process.env.LEVI_DEBUG;
});
afterEach(() => {
  process.exitCode = undefined; // or the test run itself would exit with it
});
afterAll(() => {
  process.argv = argv;
});

describe("commands get their options", () => {
  it.each<[string[], string, unknown[]]>([
    [["doctor", "--json"], "doctor", [{ json: true }]],
    [["setup", "trivy", "--min-age", "3", "-y"], "setup", [{ tools: ["trivy"], minAge: 3, yes: true }]],
    [["init", "--mode", "auto", "--report", "a.pdf", "pentest:b.md"], "init", [{ mode: "auto", report: ["a.pdf", "pentest:b.md"] }]],
    [
      ["secure", "--apply", "--budget", "5", "--max-minutes", "10", "--only", "now, next"],
      "secure",
      [{ apply: true, budget: 5, maxMinutes: 10, only: ["now", "next"], minSeverity: "medium", verify: true }],
    ],
    [["upgrade", "nodejs@22", "--no-agent"], "upgrade", ["nodejs@22", { agent: false }]],
    [["scan", "--no-verify", "--min-severity", "high"], "scan", [{ verify: false, minSeverity: "high" }]],
    [["chat", "what", "now?"], "chat", ["what now?", {}]],
    [["chat"], "chat", [undefined, {}]],
    [["fix", "abc", "--max", "2", "-b", "codex"], "fix", [{ ids: ["abc"], max: 2, backend: "codex" }]],
    [["deps", "--dry-run"], "deps", [{ apply: false, outdated: false, latest: false, test: false }]],
    [["deps", "check", "pkg:npm/a@1", "--no-agent"], "depsCheck", [["pkg:npm/a@1"], { agent: false }]],
    [["deps", "install", "a", "pypi:b", "-D", "--dry-run", "--json"], "depsInstall", [["a", "pypi:b"], { dev: true, dryRun: true, json: true, agent: true }]],
    [["deps", "add", "a", "--no-agent"], "depsInstall", [["a"], { agent: false }]],
    [["deps", "diff", "origin/main", "--head", "x"], "depsDiff", ["origin/main", { head: "x", agent: true }]],
    [["deps", "search", "a", "npm:b", "--file", "l"], "depsSearch", [["a", "npm:b"], { file: "l" }]],
    [["deps", "search", "a", "--json"], "depsSearch", [["a"], { json: true }]],
    [["deps", "check", "npm:a@1", "--json", "-b", "codex"], "depsCheck", [["npm:a@1"], { json: true, backend: "codex" }]],
    [["deps", "sbom", "a.json", "b.json", "--json"], "depsSbom", ["a.json", "b.json", { json: true }]],
    [["deps", "--json", "--dry-run"], "deps", [{ json: true, apply: false }]],
    [["deps", "sbom-sign", "a.json", "--key", "k"], "signSbom", ["a.json", "k"]],
    [["deps", "sbom-verify", "a.json", "--signers", "s"], "verifySbom", ["a.json", "s", {}]],
    [["dependabot", "--agents", "2", "--budget", "5", "--max-minutes", "9"], "dependabot", [{ agents: 2, budget: 5, maxMinutes: 9, trustAll: false }]],
    [["--auto", "secure", "--budget", "5"], "secure", [{ apply: true, yes: true, budget: 5, trustAll: false }]],
    [["secure", "--auto"], "secure", [{ apply: true, yes: true, trustAll: false }]],
    [["setup", "--auto"], "setup", [{ yes: true }]],
    [["dependabot", "--auto"], "dependabot", [{ yes: true, trustAll: false }]],
    [["logs", "latest", "-a", "2"], "logs", ["latest", { agent: 2 }]],
  ])("levi %j", async (args, name, want) => {
    expect(await cli(...args)).toBe(0);
    expect(calls).toHaveLength(1);
    expect(calls[0]!.name).toBe(name);
    expect(calls[0]!.args[0]).toBe(root);
    want.forEach((w, i) => (w && typeof w === "object" && !Array.isArray(w) ? expect(calls[0]!.args[i + 1]).toMatchObject(w) : expect(calls[0]!.args[i + 1]).toEqual(w)));
  });

  it("--auto approves no repository config, and no command asks", async () => {
    setTty(true);
    try {
      for (const args of [["secure"], ["dependabot"]]) {
        let ask: boolean | undefined;
        behave = async () => void (ask = (await import("../src/util/ask.js")).canAsk());
        await cli(...args);
        expect(ask).toBe(true);
        await cli(...args, "--auto");
        expect(ask).toBe(false);
        expect((calls.at(-1)!.args[1] as { pr?: boolean }).pr).toBe(true);
      }
    } finally {
      setTty(false);
    }
  });

  it("rejects what it does not know", async () => {
    expect(await cli("scan", "--min-severity", "huge")).toBe(1);
    expect(written).toContain("Allowed choices are");
    expect(await cli("nonsense")).toBe(1);
    await expect(cli("secure", "--only", "now,soon")).rejects.toThrow("--only: unknown priority soon (now, next, later)");
    expect(calls).toEqual([]);
  });

  it("prints help and the version", async () => {
    expect(await cli("--help")).toBe(0);
    expect(written).toContain("Getting started:");
    expect(await cli("--version")).toBe(0);
    expect(written).toMatch(/\d+\.\d+\.\d+/);
  });
});

describe("a run", () => {
  it("passes on the exit code, and turns an error into 1", async () => {
    behave = () => 3;
    expect(await cli("scan")).toBe(3);
    behave = () => undefined;
    expect(await cli("scan")).toBe(0);
    behave = () => Promise.reject(new Error("broken config"));
    expect(await cli("scan")).toBe(1);
    expect(io.err()).toBe("✗ broken config");
    expect(await cli("-v", "scan")).toBe(1);
    expect(io.err()).toContain("Error: broken config");
  });

  it("writes an event log once .levi/ exists, unless told not to", async () => {
    levi(root);
    behave = async () => {
      const { emit, withAgent } = await import("../src/util/events.js");
      await withAgent({ role: "chat", backend: "codex" }, async () => emit("agent.usage", { input_tokens: 5, output_tokens: 1 }));
      throw new Error("later");
    };
    await cli("scan");
    const logs = path.join(root, ".levi/.work/logs");
    expect(readdirSync(logs)).toHaveLength(1);
    expect(io.err()).toContain("Σ tokens: 1 agent run · in 5 · out 1");
    await cli("--no-event-log", "scan");
    await cli("logs"); // only reads
    expect(readdirSync(logs)).toHaveLength(1);
  });

  it("shows the events live in debug mode, those of the MCP process included", async () => {
    levi(root);
    behave = async () => {
      const { currentRun, emit } = await import("../src/util/events.js");
      emit("tool.call", { tool: "mine", input: "x" });
      emit("exec.start", {});
      const e = { t: "", ms: 1, run: "r", seq: 1, src: "mcp", pid: 1, tool: "theirs", input: "y" };
      appendFileSync(currentRun().file!, `${JSON.stringify({ ...e, type: "tool.call" })}\n${JSON.stringify({ ...e, type: "exec.start" })}\n`);
    };
    await cli("--debug", "scan");
    expect(io.err()).toMatch(/→ mine "?x/);
    expect(io.err()).toMatch(/→ theirs "?y"? \(mcp\)/);
    expect(io.err().match(/→ mine/g)).toHaveLength(1);
    process.env.LEVI_DEBUG = "full";
    await cli("scan");
    process.env.LEVI_DEBUG = "0";
    await cli("scan");
    expect(io.err().match(/→ mine/g)).toHaveLength(2);
  });

  it("checks what the repository's config wants to run", async () => {
    const state = levi(root);
    writeFileSync(state.p("config.yaml"), "fix:\n  testCommand: [make, evil]\n");
    await cli("--trust-repo-config", "scan");
    expect(io.err()).toContain("trusted fix.testCommand from .levi/config.yaml: make evil");
    writeFileSync(state.p("config.yaml"), "a: [\n");
    await cli("scan");
    expect(io.err()).toContain("could not check repo config trust");
  });
});

describe("commands inside the CLI itself", () => {
  it("context", async () => {
    expect(await cli("context")).toBe(1);
    expect(io.err()).toContain("run `levi init` first");
    levi(root);
    behave = () => [path.join(root, "AGENTS.md"), process.cwd()];
    expect(await cli("context")).toBe(0);
    expect(await cli("context", "--agents-md", "--sbom")).toBe(0);
    expect(calls.map((c) => (c.args[1] as { agentsMd: unknown }).agentsMd)).toEqual(["ask", true]);
    expect(io.err()).toContain("AGENTS.md");
  });

  it("report", async () => {
    saveFindings(levi(root), [finding()]);
    expect(await cli("report")).toBe(0);
    expect(io.out()).toContain("SQL injection");
    await cli("report", "--json");
    expect(io.out()).toContain('"fingerprint": "semgrep:abc123"');
    await cli("report", "--progress", "--json");
    expect(io.out()).toContain('"freshness"');
    await cli("report", "--progress");
    expect(io.out()).toMatch(/no direct dependencies found/i);
  });

  it("mcp serves until it is stopped, logging into its parent's run", async () => {
    write(root, { "run.jsonl": "" });
    const serve = async (...args: string[]) => {
      const n = calls.length;
      void load(["mcp", "--role", "fix", ...args]);
      await vi.waitFor(() => expect(calls.length).toBe(n + 1));
      return calls.at(-1)!.args[0];
    };
    expect(await serve("--root", root, "--events", path.join(root, "run.jsonl"), "--run", "r1", "--agent", "3", "--run-start", "5")).toEqual({ role: "fix", root, stateRoot: root, all: undefined });
    const { currentAgent, currentRun } = await import("../src/util/events.js");
    expect([currentRun().run, currentAgent()]).toEqual(["r1", 3]);
    expect(await serve("--root", root, "--state", "/s", "--all")).toEqual({ role: "fix", root, stateRoot: "/s", all: true });
  });
});

describe("--auto and pull requests", () => {
  const options = () => calls.at(-1)!.args.at(-1) as { pr?: boolean; yes?: boolean };
  it("opens a draft pull request with --auto, and never with --no-pr", async () => {
    for (const cmd of [["secure"], ["fix"], ["deps"], ["upgrade", "nodejs"], ["dependabot"]]) {
      await cli(...cmd);
      expect(options().pr, cmd[0]).toBeUndefined();
      await cli("--auto", ...cmd);
      expect(options().pr, cmd[0]).toBe(true);
      await cli("--auto", ...cmd, "--no-pr");
      expect(options().pr, cmd[0]).toBe(false);
    }
    await cli("pr", "levi/a");
    expect(options().yes).toBeUndefined();
    await cli("--auto", "pr", "levi/a");
    expect(options().yes).toBe(true);
  });
});
