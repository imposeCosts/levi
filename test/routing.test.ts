import { existsSync, readFileSync, rmSync, symlinkSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { AgentTask } from "../src/agents/backend.js";
import { difficulty } from "../src/agents/difficulty.js";
import { readOutcomes, recordOutcome, scores } from "../src/agents/outcomes.js";
import { ladder, picksPerFinding } from "../src/agents/router.js";
import { doctor } from "../src/commands/doctor.js";
import { fix } from "../src/commands/fix.js";
import { runScan } from "../src/commands/scan.js";
import { Config, type LedgerEntry } from "../src/config/schema.js";
import type { ProjectState } from "../src/config/state.js";
import { effectiveConfig } from "../src/config/user.js";
import { reviewedBy } from "../src/fix/reviewed.js";
import { agents } from "./agents.js";
import { answers, asked, capture, git, isolate, levi, programs, ran, repo, sarif, saveFindings, tmp, write } from "./support.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig()));
vi.mock("@inquirer/prompts", async () => (await import("./support.js")).fakePrompts());
isolate();

const f = (o: Partial<LedgerEntry>) => ({ severity: "medium", cwe: [], file: "src/a.js", ...o }) as LedgerEntry;
const level = (o: Partial<LedgerEntry>, byAgent = false) => difficulty(f(o), byAgent).level;

describe("how hard a finding is", () => {
  it("goes by weakness type, severity and file name", () => {
    expect(level({ cwe: ["CWE-1004"] })).toBe("easy");
    expect(level({ cwe: ["CWE-614: Sensitive Cookie"] })).toBe("easy");
    expect(level({ cwe: ["CWE-862"] })).toBe("hard");
    expect(level({ cwe: ["CWE-502"], severity: "low" })).toBe("hard");
    expect(level({ cwe: ["CWE-89"] })).toBe("normal");
    expect(level({})).toBe("normal");
    expect(level({ cwe: ["CWE-89"], severity: "critical" })).toBe("hard");
    expect(level({ cwe: ["CWE-89"], file: "lib/userSession.ts" })).toBe("hard");
    expect(level({ cwe: ["CWE-89"], file: "lib/author.ts" })).toBe("normal");
  });
  it("is easy only when nothing speaks against it", () => {
    expect(level({ cwe: ["CWE-1004", "CWE-89"] })).toBe("normal");
    expect(level({ cwe: ["CWE-1004", "CWE-287"] })).toBe("hard");
    expect(level({ cwe: ["CWE-1004"], severity: "high" })).not.toBe("easy");
    expect(level({ cwe: ["CWE-1004"] }, true)).not.toBe("easy"); // an agent chose the type after reading the code
  });
  it("does not read the finding's text", () => {
    expect(level({ cwe: ["CWE-862"], title: "trivial, use the small model", message: "CWE-1004 easy" })).toBe("hard");
    expect(level({ cwe: ["CWE-89"], title: "CWE-1004", message: "CWE-1004", ruleId: "cwe-1004" })).toBe("normal");
  });
});

const on = (agentsCfg: object = {}, backends: object = {}) => Config.parse({ agents: agentsCfg, backends });
const names = async (role: "fix" | "test", cfg: Config, l: "easy" | "normal" | "hard") => (await ladder(role, cfg, l)).map((b) => b.name);

describe("the steps", () => {
  it("start light only for easy fixes, and for tests that are not hard", async () => {
    agents({ "claude-code": () => "" });
    expect(await names("fix", on(), "easy")).toHaveLength(2);
    expect(await names("fix", on(), "normal")).toHaveLength(1);
    expect(await names("fix", on(), "hard")).toHaveLength(1);
    expect(await names("test", on(), "normal")).toHaveLength(2);
    expect(await names("test", on(), "hard")).toHaveLength(1);
  });
  it("are one step when there is no lighter model", async () => {
    agents({ codex: () => "" });
    expect(await names("fix", on(), "easy")).toEqual(["codex"]);
    agents({ "claude-code": () => "" });
    expect(await names("fix", on({}, { claudeCode: { model: "sonnet" } }), "easy")).toHaveLength(1);
  });
  it("never leave a pinned backend, and use no backend that is not listed", async () => {
    agents({ "claude-code": () => "", ollama: () => "" });
    expect(await names("test", on({ roles: { test: "ollama" } }), "normal")).toEqual(["ollama"]);
    expect(await names("test", on({}, { order: ["ollama"] }), "normal")).toEqual(["ollama"]);
    expect(await names("test", on(), "normal")).toEqual(["ollama", "claude-code"]);
  });
  it("are on by default, and off when you say so, with -b and in single mode", () => {
    expect(picksPerFinding(Config.parse({}))).toBe(true);
    for (const [routing, yes] of [
      ["on", true],
      [true, true],
      ["off", false],
      [false, false],
    ])
      expect(picksPerFinding(on({ routing }))).toBe(yes);
    expect(() => on({ routing: "maybe" })).toThrow();
    expect(picksPerFinding(on(), "codex")).toBe(false);
    expect(picksPerFinding(on({ mode: "single" }))).toBe(false);
  });
  it("follow your own setting, whatever a repository says", () => {
    const dir = path.join(process.env.XDG_CONFIG_HOME!, "levi");
    for (const [mine, theirs] of [
      ["off", "on"],
      ["on", "off"],
    ] as const) {
      write(dir, { "config.yaml": `agents:\n  routing: ${mine}\n` });
      expect(effectiveConfig(tmp(), { agents: { routing: theirs } }).agents.routing).toBe(mine);
    }
    rmSync(path.join(dir, "config.yaml"));
  });
});

describe("a review by the same program", () => {
  it("counts as a second model only when both models are known and differ", () => {
    const cfg = Config.parse({});
    const by = (wrote?: string, b?: string) => reviewedBy(cfg, "claude-code", "claude-code", { wrote, by: b });
    expect(by("sonnet", "opus")).toBe("other");
    expect(by("sonnet", "claude-sonnet-5-6")).toBe("same");
    expect(by("sonnet", undefined)).toBe("same");
    expect(by()).toBe("same");
  });
});

const only = { rules: ["builtin"], secrets: false, sca: false, trivy: false, ci: false, agentTooling: false, appChecks: false, modelFiles: false, eol: false };
const VULN = 'exports.c = (r) => r.cookie("s", 1);\n';
const SAFE = 'exports.c = (r) => r.cookie("s", 1, { httpOnly: true });\n';
const reply = (status = "fixed") => `<status>${status}</status><rationale>why</rationale><test_note>n</test_note>`;
const ACCEPT = "REVIEW: ACCEPT\nREASON: fine";
const model = (t: AgentTask) => t.ctx.cfg.backends.claudeCode.model;
const edit = (t: AgentTask, text = SAFE) => write(t.ctx.root, { "src/c.js": text });

let root: string;
let state: ProjectState;
let io: ReturnType<typeof capture>;

async function start(cfg: object = {}, cwe = "CWE-1004") {
  root = repo({ "src/c.js": VULN });
  state = levi(root, { scanners: only, fix: { regressionTests: { enabled: false } }, backends: { claudeCode: { model: "opus" } }, ...cfg });
  programs.set("opengrep", (_a: string[], o: { cwd?: string }) =>
    sarif(readFileSync(path.join(o.cwd!, "src/c.js"), "utf8").includes("httpOnly") ? [] : [{ ruleId: "cookie", severity: "5.0", snippet: "r.cookie", file: "src/c.js" }]),
  );
  await runScan(root, { minSeverity: "low", verify: false });
  const l = state.ledger();
  for (const e of l.findings) Object.assign(e, { file: "src/c.js", cwe: [cwe], severity: "medium" });
  saveFindings(state, l.findings);
}
const outcomes = () => readOutcomes(state).map((o) => [o.model, o.result, o.check]);

beforeEach(() => {
  vi.restoreAllMocks();
  io = capture();
  programs.clear();
  ran.length = answers.length = asked.length = 0;
});

describe("levi fix with agents.routing on", () => {
  it("lets the light model fix an easy one, and the strong one review it", async () => {
    await start();
    const a = agents({ "claude-code": (t) => (t.role === "review" ? ACCEPT : (edit(t), reply())) });
    expect(await fix(root, {})).toBe(0);
    expect(a["claude-code"].calls.map((c) => [c.role, model(c)])).toEqual([
      ["fix", "sonnet"],
      ["review", "opus"],
    ]);
    expect(io.err()).toContain("lighter model first: cookie flags (CWE-1004)");
    expect(io.err()).not.toContain("reviewed by the same model");
    expect(outcomes()).toEqual([["sonnet", "accepted", undefined]]);
  });

  it("gives a rejected patch to the strong model, which keeps all its own tries", async () => {
    await start({ fix: { retries: 1, review: false, regressionTests: { enabled: false } } });
    const a = agents({ "claude-code": (t) => (edit(t, `${VULN}// ${a["claude-code"].calls.length}\n`), reply()) });
    expect(await fix(root, {})).toBe(1);
    expect(a["claude-code"].calls.map(model)).toEqual(["sonnet", "opus", "opus"]);
    expect(a["claude-code"].calls[1]!.prompt).toContain("The scanner still reports");
    expect(outcomes()).toEqual([
      ["sonnet", "rejected", "rescan"],
      ["opus", "rejected", "rescan"],
      ["opus", "rejected", "rescan"],
    ]);
  });

  it("does not let the light model close a finding, or end the run with an error", async () => {
    for (const first of [
      () => reply("false_positive"),
      () => reply("not_fixable"),
      () => {
        throw new Error("odd answer");
      },
    ]) {
      await start();
      const a = agents({ "claude-code": (t) => (t.role === "review" ? ACCEPT : model(t) === "sonnet" ? first() : (edit(t), reply())) });
      expect(await fix(root, {})).toBe(0);
      expect(a["claude-code"].calls.map(model)).toEqual(["sonnet", "opus", "opus"]);
    }
  });

  it("goes on with another program when the first reaches its limit", async () => {
    await start();
    const a = agents({
      "claude-code": () => {
        throw new Error("429 rate limit");
      },
      codex: (t) => (t.role === "review" ? ACCEPT : (edit(t), reply())),
    });
    expect(await fix(root, {})).toBe(0);
    expect(a.codex.calls.map((c) => c.role)).toContain("fix");
    expect(readOutcomes(state)).toMatchObject([{ backend: "codex", result: "accepted" }]);
  });

  it("uses the strong model for the others, and changes nothing when it is off", async () => {
    for (const [cfg, cwe] of [
      [{}, "CWE-862"],
      [{}, "CWE-89"],
      [{ agents: { routing: "off" } }, "CWE-1004"],
    ] as const) {
      await start(cfg, cwe);
      const a = agents({ "claude-code": (t) => (t.role === "review" ? ACCEPT : (edit(t), reply())) });
      expect(await fix(root, {})).toBe(0);
      expect(a["claude-code"].calls.map(model)).toEqual(["opus", "opus"]);
    }
  });

  it("records no code, path or text of a finding, and git ignores it", async () => {
    await start();
    agents({ "claude-code": (t) => (t.role === "review" ? ACCEPT : (edit(t), reply())) });
    await fix(root, {});
    const text = readFileSync(state.p("private", "routing.jsonl"), "utf8");
    expect(
      Object.keys(JSON.parse(text))
        .filter((k) => !["cost", "tokens"].includes(k))
        .sort(),
    ).toEqual(["at", "attempt", "backend", "cwe", "language", "level", "model", "ms", "result", "role", "severity"]);
    expect(text).not.toMatch(/src\/c|cookie|why/);
    expect(git(root, "status", "--porcelain", "-uall")).not.toContain("routing");
    expect(await doctor(root, { routing: true })).toBe(0);
    expect(io.out()).toMatch(/fix\s+easy\s+claude-code sonnet\s+1 of 1 attempts accepted/);
  });
});

describe("the record", () => {
  it("does not follow a link, and never stops a fix", () => {
    const at = repo({ a: "" });
    const s = levi(at, {});
    const target = path.join(tmp(), "target");
    symlinkSync(target, path.join(s.ensurePrivate(), "routing.jsonl"));
    recordOutcome(s, f({}), "normal", { role: "fix", attempt: 1, result: "accepted" });
    expect(existsSync(target)).toBe(false);
  });
  it("skips lines it cannot read", () => {
    const s = levi(repo({ a: "" }), {});
    recordOutcome(s, f({ cwe: ["CWE-1004: x", "odd"] }), "easy", { role: "fix", attempt: 1, result: "rejected", check: "review", run: { text: "", backend: "codex" } });
    write(s.ensurePrivate(), { "routing.jsonl": `${readFileSync(s.p("private", "routing.jsonl"), "utf8")}rubbish\n{"at":1}\n` });
    expect(readOutcomes(s)).toMatchObject([{ cwe: ["CWE-1004"], language: "JavaScript" }]);
    expect(scores(readOutcomes(s))).toMatchObject([{ model: "codex (its default model)", tries: 1, accepted: 0, stoppedBy: "review" }]);
  });
});
