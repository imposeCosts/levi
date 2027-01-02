import { existsSync, readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { AgentTask } from "../src/agents/backend.js";
import { fix } from "../src/commands/fix.js";
import { runScan } from "../src/commands/scan.js";
import type { ProjectState } from "../src/config/state.js";
import { attacks } from "../src/fix/attack.js";
import { Config } from "../src/config/schema.js";
import { prBody } from "../src/git/pr.js";
import { agents } from "./agents.js";
import { capture, git, isolate, levi, programs, repo, sarif, write } from "./support.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig()));
isolate();

const only = { rules: ["builtin"], secrets: false, sca: false, trivy: false, ci: false, agentTooling: false, appChecks: false, modelFiles: false, eol: false };
const VULN = 'exports.q = (x) => "SELECT " + x;\n';
/** Checks only how the value starts. */
const NARROW = 'exports.q = (x) => (/^\\d/.test(x) ? "SELECT ".concat(x) : "SELECT NaN");\n';
const SAFE = 'exports.q = (x) => "SELECT ".concat(Number(x));\n';
const THROWS = 'exports.q = (x) => { if (!/^\\d+$/.test(x)) throw new Error("bad"); return "SELECT ".concat(x); };\n';
const FIXED = "<status>fixed</status><rationale>r</rationale><test_note>n</test_note>";
const head = 'const t = require("node:test"); const a = require("node:assert"); const { q } = require("../src/db");\n';
const PROOF = `${head}t.test("x", () => { let r = "SELECT NaN"; try { r = q("x OR 1"); } catch {} a.strictEqual(r, "SELECT NaN"); });\n`;
const ATTACK = `${head}t.test("attack", () => { let r = ""; try { r = q("1 OR 1"); } catch {} if (r.includes("OR")) throw new Error("LEVI-GOT" + "-THROUGH"); });\n`;
const NORMAL = `${head}t.test("normal", () => a.strictEqual(q("7"), "SELECT 7"));\n`;
const A = "test/way-around.test.js";
const N = "test/way-normal.test.js";
const says = (status: string, how = "a number first, then anything") => `<status>${status}</status><how>${how}</how><attack_test>${A}</attack_test><normal_test>${N}</normal_test>`;

let root: string;
let state: ProjectState;
const branch = () => git(root, "branch", "--list", "levi/fix-*", "--format=%(refname:short)");
const report = () =>
  readFileSync(
    path.join(
      state.reportsDir,
      readdirSync(state.reportsDir).find((f) => f.startsWith("fix-"))!,
    ),
    "utf8",
  );
const edit = (t: AgentTask, files: Record<string, string>) => write(t.ctx.root, files);

async function start(fixCfg: object = {}) {
  root = repo({ "src/db.js": VULN });
  state = levi(root, { scanners: only, fix: { review: false, retries: 1, regressionTests: { retries: 0, fileCommand: ["node", "--test", "{files}"] }, ...fixCfg } });
  programs.set("opengrep", (_a, o) => sarif(readFileSync(path.join(o.cwd!, "src/db.js"), "utf8").includes('" + x') ? [{ ruleId: "sqli", severity: "8.0", snippet: "s" }] : []));
  await runScan(root, { minSeverity: "low", verify: false });
}
/** One patch per attempt; the attacker answers with `attack`. */
function team(patches: string[], attack: (t: AgentTask, n: number) => string | Promise<string>) {
  let n = 0;
  let round = 0;
  return agents({
    codex: (t) => {
      if (t.role === "attack") return attack(t, ++round);
      if (t.role === "test") return (edit(t, { "test/db.test.js": PROOF }), "<status>written</status><asserts>numbers only</asserts>");
      return (edit(t, { "src/db.js": patches[n++]! }), FIXED);
    },
  });
}
const bypass =
  (attack = ATTACK, normal = NORMAL) =>
  (t: AgentTask) => (edit(t, { [A]: attack, [N]: normal }), says("bypassed"));

beforeEach(() => {
  vi.restoreAllMocks();
  capture();
  programs.clear();
});

describe("attacking a patch with tests", () => {
  it("sends a patch back that an attack gets past, and repeats the attack on the next one", async () => {
    await start();
    const a = team([NARROW, SAFE], (t, n) => (n === 1 ? bypass()(t) : says("held", "encodings")));
    expect(await fix(root, {})).toBe(0);
    const of = (role: string) => a.codex.calls.filter((c) => c.role === role);
    expect(of("fix")[1]!.prompt).toContain("Another attack gets past your change: a number first, then anything");
    expect(of("fix")[1]!.prompt).toContain('q("1 OR 1")');
    expect(of("test")[1]!.prompt).toContain('q("1 OR 1")');
    expect(git(root, "show", `${branch()}:src/db.js`)).toBe(SAFE.trim());
    // The attack itself is not committed.
    expect(git(root, "diff", "--name-only", "main", branch()).split("\n")).toEqual(["src/db.js", "test/db.test.js"]);
    expect(git(root, "log", "-1", "--format=%B", branch())).toContain("\nAttack: an agent looked for a way around this patch and could show none with a test");
    expect(report()).toContain("could show none with a test");
  }, 60_000);

  it("rejects when the next patch lets the same attack through, or breaks harmless use", async () => {
    for (const [second, why] of [
      [NARROW, "An attack that got past your last patch still works"],
      ['exports.q = () => "SELECT NaN";\n', "harmless use no longer works"],
    ] as const) {
      await start();
      const io = capture();
      const a = team([NARROW, second], bypass());
      expect(await fix(root, {})).toBe(1);
      expect(io.err()).toContain(why);
      expect(branch()).toBe("");
      expect(a.codex.calls.filter((c) => c.role === "attack")).toHaveLength(1);
      expect(report()).toContain("was not stopped by the next one");
    }
  }, 60_000);

  it.each([
    ["the patch refuses the input with an error", THROWS, ATTACK, NORMAL, "The attack test passes on the patched code"],
    ["the test fails for another reason", THROWS, `${head}t.test("x", () => { q("1 OR 1"); });\n`, NORMAL, "does not contain the agreed words"],
    ["the test cannot load", SAFE, `require("../src/gone");\n`, NORMAL, "fails to load"],
    ["harmless use does not work", NARROW, ATTACK, `${head}t.test("n", () => a.strictEqual(q("7"), "no"));\n`, "harmless use must pass"],
    ["the words stand in the test in one piece", SAFE, `${head}throw new Error("LEVI-GOT-THROUGH");\n`, NORMAL, "in one piece"],
  ])(
    "does not count an attack when %s",
    async (_name, patch, attack, normal, why) => {
      await start();
      const a = team([patch], bypass(attack, normal));
      expect(await fix(root, {})).toBe(0);
      const tries = a.codex.calls.filter((c) => c.role === "attack");
      expect(tries).toHaveLength(2);
      expect(tries[1]!.prompt).toContain(why);
      expect(git(root, "diff", "--name-only", "main", branch()).split("\n")).toEqual(["src/db.js", "test/db.test.js"]);
      // What the agent only argues is told, without the way in.
      const body = await prBody(root, git(root, "rev-parse", "main"), branch());
      expect(body).toContain("**Attacked.** an agent suspects a way around this patch");
      expect(body).not.toContain("a number first");
      expect(report()).toContain("could not be shown: a number first, then anything");
    },
    60_000,
  );

  it("undoes what the attacker changes elsewhere", async () => {
    await start();
    team([SAFE], (t) => (edit(t, { "src/db.js": VULN, "src/extra.js": "x", [A]: ATTACK, [N]: NORMAL }), says("bypassed")));
    expect(await fix(root, {})).toBe(0);
    expect(git(root, "show", `${branch()}:src/db.js`)).toBe(SAFE.trim());
    expect(existsSync(path.join(root, "src/extra.js"))).toBe(false);
    expect(git(root, "diff", "--name-only", "main", branch())).not.toContain("extra");
  }, 60_000);

  it("keeps the patch when the attacker fails", async () => {
    await start();
    team([SAFE], () => Promise.reject(new Error("out of usage")));
    expect(await fix(root, {})).toBe(0);
    expect(report()).toContain("not tried: out of usage");
    expect(git(root, "log", "-1", "--format=%B", branch())).not.toContain("Attack:");
  }, 60_000);

  it("runs only when it is on, for serious findings, and with something levi can run", async () => {
    const at = (attack: string, severity: string) => attacks(Config.parse({ fix: { attack } }), { severity: severity as never });
    expect([at("high", "high"), at("high", "medium"), at("all", "low"), at("off", "critical")]).toEqual([true, false, true, false]);
    for (const cfg of [{ attack: "off" }, { regressionTests: { enabled: false } }]) {
      await start(cfg);
      const a = team([SAFE], () => says("held"));
      expect(await fix(root, {})).toBe(0);
      expect(a.codex.calls.map((c) => c.role)).not.toContain("attack");
    }
  }, 60_000);

  it("prefers another backend than the one that wrote the patch", async () => {
    await start();
    const both = (t: AgentTask) =>
      t.role === "attack" ? says("held") : t.role === "test" ? (edit(t, { "test/db.test.js": PROOF }), "<status>written</status>") : (edit(t, { "src/db.js": SAFE }), FIXED);
    const a = agents({ codex: both, "claude-code": both });
    expect(await fix(root, {})).toBe(0);
    const who = (role: string) => (["codex", "claude-code"] as const).filter((n) => a[n].calls.some((c) => c.role === role));
    expect(who("attack")).not.toEqual(who("fix"));
  }, 60_000);
});
