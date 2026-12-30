import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { AgentTask } from "../src/agents/backend.js";
import { fix } from "../src/commands/fix.js";
import { runScan } from "../src/commands/scan.js";
import type { ProjectState } from "../src/config/state.js";
import { resetDecisions } from "../src/decisions/client.js";
import { excerpt, riskBonus } from "../src/decisions/scan.js";
import { prBody } from "../src/git/pr.js";
import { scanRepo } from "../src/scanners/run.js";
import { agents } from "./agents.js";
import { capture, finding, git, isolate, levi, programs, repo, sarif, stubFetch, write } from "./support.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig()));
vi.mock("../src/scanners/run.js", async (orig) => ({ ...(await orig<object>()), scanRepo: vi.fn() }));
const home = isolate();

let root: string;
let st: ProjectState;
let out: ReturnType<typeof capture>;
let asked: string[];

/** A decision model that answers by what it reads. */
function model(p: (state: string) => number | Response, settings: object | null = {}) {
  asked = [];
  write(home, { ".config/levi/config.yaml": JSON.stringify(settings ? { decisions: { enabled: true, ...settings } } : {}) });
  process.env.XDG_CACHE_HOME = path.join(home, "cache", path.basename(root));
  resetDecisions();
  return stubFetch([
    [/\/v1\/models$/, { data: [{ id: "d1.gguf", architecture: { output_modalities: ["decisions"] } }] }],
    [
      /\/v1\/systemone$/,
      (_u: string, init?: RequestInit) => {
        const { state } = JSON.parse(init!.body as string) as { state: string };
        asked.push(state);
        const a = p(state);
        return a instanceof Response ? a : { answers: { q: { type: "noul", noul: a } } };
      },
    ],
  ]);
}
const hunted = (t: AgentTask) => /src\/\w+\.js/.exec(t.prompt.slice(t.prompt.indexOf("src/")))?.[0];
const TRUE = "VERDICT: TRUE_POSITIVE\nCONFIDENCE: 9\nRATIONALE: yes";
const nothing = '```json\n{"read": [], "findings": []}\n```';
const by = (t: AgentTask) => (t.role === "hunt" ? nothing : TRUE);
const found = (f: object[]) => vi.mocked(scanRepo).mockResolvedValue({ findings: f as never, ran: ["opengrep"], completeTools: ["opengrep"], skipped: [] });
const two = () => [finding({ fingerprint: "f:a", file: "src/a.js", title: "In a" }), finding({ fingerprint: "f:b", file: "src/b.js", title: "In b" })];
const scan = (o: object = {}) => runScan(root, { minSeverity: "low", ...o });
const report = (kind: string) =>
  readFileSync(
    path.join(
      st.reportsDir,
      readdirSync(st.reportsDir)
        .filter((f) => f.startsWith(kind))
        .sort()
        .at(-1)!,
    ),
    "utf8",
  );
const outcome = () => st.ledger().findings.map(({ fingerprint, status, severity, verification }) => ({ fingerprint, status, severity, verdict: verification?.verdict }));

beforeEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  out = capture();
  programs.clear();
  root = repo({ "src/a.js": "run(a)\n", "src/b.js": "run(b)\n" });
  st = levi(root);
  found(two());
});

describe("estimates in a scan", () => {
  it("are shown, and change neither status nor severity, however low", async () => {
    agents({ "claude-code": by });
    model(() => 0.5, null);
    await scan();
    const without = outcome();
    root = repo({ "src/a.js": "run(a)\n", "src/b.js": "run(b)\n" });
    st = levi(root);
    found(two());
    model(() => 0.01);
    const r = await scan();
    expect(outcome()).toEqual(without);
    expect(r.exitCode).toBe(2);
    expect(st.ledger().findings[0]!.estimate).toMatchObject({ p: 0.01, model: "d1", question: "finding-real@1" });
    expect(report("scan-")).toContain("_(estimate: 1% real)_");
    expect(report("scan-")).toMatch(/## Files by estimated risk[\s\S]*uncalibrated[\s\S]*`src\/a\.js` \| 1%/);
  });

  it("are not made with --no-verify, or when only the repository asks for them", async () => {
    agents({ "claude-code": by });
    const urls = model(() => 0.9);
    await scan({ verify: false });
    st = levi(root, { decisions: { enabled: true } });
    const more = model(() => 0.9, null);
    await scan();
    expect([...urls, ...more].filter((u) => u.includes("8031"))).toEqual([]);
  });

  it("are not asked twice for the same code, and go when the code changes", async () => {
    agents({ "claude-code": by });
    model(() => 0.9);
    await scan();
    const n = asked.length;
    await scan();
    expect(asked.length).toBe(n);
    write(root, { "src/a.js": "safe(a)\n" });
    found(two());
    await scan({ verify: false });
    expect(st.ledger().findings.map((f) => !!f.estimate)).toEqual([false, true]);
  });

  it("decide the order only when asked to", async () => {
    levi(root, { triage: { hunt: { maxBatches: 1 } } });
    for (const [order, first] of [
      [false, "a"],
      [true, "b"],
    ] as const) {
      found(two());
      const state = levi(root);
      state.saveLedger({ version: 1, updatedAt: "", findings: [] });
      const a = agents({ "claude-code": by });
      model((s) => (s.includes("src/b.js") ? 0.9 : 0.1), { order });
      await scan();
      const calls = a["claude-code"].calls;
      expect(hunted(calls.find((c) => c.role === "hunt")!)).toBe(`src/${first}.js`);
      expect(calls.find((c) => c.role === "verify")!.prompt).toContain(`In ${first}`);
    }
  });

  it("stop with one warning when the server fails, and the scan goes on", async () => {
    const a = agents({ "claude-code": by });
    model(() => new Response("", { status: 500 }));
    expect((await scan()).exitCode).toBe(2);
    expect(asked).toHaveLength(1);
    expect(out.err().match(/no estimates for the rest of this run/g)).toHaveLength(1);
    expect(a["claude-code"].calls.map((c) => c.role)).toEqual(["hunt", "verify", "verify"]);
  });
});

describe("what a file's estimate is made of", () => {
  it("can only move a file up", () => {
    expect([0, 0.2, 0.5, 0.75, 1].map(riskBonus)).toEqual([0, 0, 0, 4, 8]);
  });
  it("sends the lines around what looks risky, up to a size", () => {
    const text = [...Array(2000).fill("const filler = 1;"), "eval(x)", ...Array(2000).fill("const filler = 2;")].join("\n");
    const e = excerpt(text, [/eval\(/]);
    expect(e).toContain("eval(x)");
    expect(e.split("\n")).toHaveLength(11);
    expect(excerpt(text, [/filler/]).length).toBeLessThanOrEqual(8_000);
    expect(excerpt("short", [])).toBe("short");
  });
});

describe("the estimate of a fix", () => {
  const VULN = 'exports.q = (x) => "SELECT " + x;\n';
  const SAFE = 'exports.q = (x) => "SELECT " + Number(x);\n';
  const fixer = (t: AgentTask) => (t.role === "review" ? "REVIEW: ACCEPT\nREASON: fine" : (write(t.ctx.root, { "src/db.js": SAFE }), "<status>fixed</status><rationale>why</rationale>"));
  const branch = () => git(root, "branch", "--list", "levi/fix-*", "--format=%(refname:short)");
  beforeEach(() => {
    root = repo({ "src/db.js": VULN });
    st = levi(root, { scanners: { rules: ["builtin"], secrets: false, sca: false, trivy: false, ci: false }, fix: { regressionTests: { enabled: false } } });
    programs.set("opengrep", (_a, o) => sarif(readFileSync(path.join(o.cwd!, "src/db.js"), "utf8").includes('" + x') ? [{ ruleId: "sqli", severity: "8.0" }] : []));
    st.saveLedger({ version: 1, updatedAt: "", findings: [finding()] });
  });

  it("is in the pull request of its branch, marked as uncalibrated, and nowhere else", async () => {
    agents({ "claude-code": fixer });
    model(() => 0.03); // a low one does not stop the fix
    expect(await fix(root, {})).toBe(0);
    expect(asked).toHaveLength(1);
    expect(asked[0]).toContain("Number(x)");
    const f = st.ledger().findings;
    expect(f[0]!.fix).toMatchObject({ branch: branch(), estimate: { p: 0.03, question: "fix-complete@1" } });
    const body = await prBody(root, "main", branch(), [], f);
    expect(body).toContain("**Model estimate that this fix is complete: 3%.** Uncalibrated: a raw score from `d1`");
    expect(await prBody(root, "main", git(root, "rev-parse", branch()), [], f)).not.toContain("Model estimate");
    expect(report("fix-")).toContain("uncalibrated (d1): `src/db.js:1` 3%");
  });

  it("is left out when there is none", async () => {
    for (const settings of [null, {}]) {
      agents({ "claude-code": fixer });
      model(() => new Response("", { status: 500 }), settings);
      expect(await fix(root, {})).toBe(0);
      expect(await prBody(root, "main", branch(), [], st.ledger().findings)).not.toContain("Model estimate");
      git(root, "branch", "-D", branch());
      st.saveLedger({ version: 1, updatedAt: "", findings: [finding()] });
    }
  });
});
