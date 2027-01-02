import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { AgentTask } from "../src/agents/backend.js";
import { fix } from "../src/commands/fix.js";
import { init, withoutThreat } from "../src/commands/init.js";
import { placeIn, triage } from "../src/commands/triage.js";
import { ThreatModel } from "../src/config/schema.js";
import { ProjectState } from "../src/config/state.js";
import { securityHistory } from "../src/context/security-history.js";
import { IMPORT_TOOL, recheckHunted } from "../src/triage/hunt.js";
import { agents } from "./agents.js";
import { capture, commit, finding, git, isolate, levi, programs, repo, sarif, saveFindings, tmp, write } from "./support.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig()));
isolate();

const CODE = "const a = 1;\nexports.q = (x) => db.query('SELECT ' + x);\nexports.r = (x) => x;\n";
const YES = "VERDICT: TRUE_POSITIVE\nCONFIDENCE: 9\nPRECONDITIONS: none\nACCESS: none\nCVSS: AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N\nRATIONALE: src/db.js:2 is built from input";
const NO = "VERDICT: FALSE_POSITIVE\nCONFIDENCE: 9\nREFUTED_BY: src/db.js:1\nRATIONALE: constant";

let root: string;
let state: ProjectState;
let io: ReturnType<typeof capture>;
const csv = (...rows: string[]) => {
  const file = path.join(tmp(), "export.csv");
  writeFileSync(file, `id,title,severity,status,cwe,location,description\n${rows.join("\n")}\n`);
  return file;
};
const run = (file: string, o: object = {}) => triage(root, [file], { minSeverity: "medium", ...o });
const report = () =>
  readFileSync(
    path.join(
      state.reportsDir,
      readdirSync(state.reportsDir).find((f) => f.startsWith("triage-"))!,
    ),
    "utf8",
  );

beforeEach(() => {
  vi.restoreAllMocks();
  io = capture();
  programs.clear();
  root = repo({ "src/db.js": CODE, ".gitignore": "secret.js\n" });
  state = levi(root, { scanners: { rules: ["builtin"], secrets: false, sca: false, trivy: false, ci: false, agentTooling: false, appChecks: false, modelFiles: false, eol: false } });
});

describe("the place a report names", () => {
  it("is found in this project, however it is written", () => {
    const at = (s: string) => placeIn(root, s);
    for (const s of [
      "src/db.js:2",
      "./src/db.js:2:14",
      "/app/src/db.js:2",
      "file:///build/x/src/db.js#L2",
      `${root}/src/db.js:2`,
      "src\\db.js:2",
      "src/db.js line 2",
      "`src/db.js:2` (function q)",
      "GET https://x.test/q, src/db.js:2",
    ]) {
      expect(at(s), s).toEqual({ file: "src/db.js", line: 2 });
    }
    expect([at("src/db.js"), at("src/db.js:99")]).toEqual([{ file: "src/db.js" }, { file: "src/db.js" }]);
  });

  it("is none for what is not in the code, hidden or outside", () => {
    write(root, { "secret.js": "x", "node_modules/a/b.js": "x" });
    for (const s of ["", "https://x.test/src/db.js", "GET /api/users", "/elsewhere/db.js:2", "secret.js:1", "node_modules/a/b.js:1", "../../etc/passwd.txt", "src"])
      expect(placeIn(root, s), s).toBeNull();
  });
});

describe("levi triage", () => {
  it("checks what has a place, and lists the rest", async () => {
    saveFindings(state, [finding({ file: "src/db.js", line: 3, category: "CWE-79", title: "Known XSS", status: "accepted" })]);
    const a = agents({ codex: (t) => (t.prompt.includes("Wrong one") ? NO : YES) });
    const code = await run(
      csv(
        "P1,SQL injection,high,open,CWE-89,src/db.js:2,Input in a query",
        "P2,Wrong one,medium,open,CWE-22,src/db.js:1,no",
        "P3,Script in name,medium,open,CWE-79,src/db.js:3,known",
        "P4,Session does not end,medium,open,CWE-613,https://app.test/logout,no place",
        "P5,Old thing,high,resolved,CWE-89,src/db.js:2,done",
      ),
    );
    expect(code).toBe(2);
    expect(a.codex.calls.map((c) => c.role)).toEqual(["verify", "verify"]);
    const mine = state
      .ledger()
      .findings.filter((f) => f.tool === IMPORT_TOOL)
      .sort((x, y) => y.line! - x.line!);
    expect(mine).toMatchObject([
      { title: "SQL injection", file: "src/db.js", line: 2, status: "triaged", severity: "high", verification: { verdict: "true_positive" } },
      { title: "Wrong one", status: "false_positive" },
    ]);
    expect(mine[0]!.message).toContain("From: export.csv, P1.");
    expect(io.err()).toContain("1 finding(s) left out");
    expect(io.err()).toContain("Session does not end  @ https://app.test/logout");
    expect(io.err()).toContain("1 confirmed, 1 false, 0 need a look, 1 known already, 1 without a place");
    expect(report()).toContain("| no place in this code | medium | — | Session does not end |");
    expect(report()).toContain("| known already (accepted) |");
    // The vector is the agent's; that no login is needed comes from its other answer. A closed finding has no score.
    expect(report()).toContain("| true positive | high | 9.1 | SQL injection |");
    expect(report()).toContain("| false positive | medium | — | Wrong one |");

    // The same file again adds nothing.
    expect(await run(csv("P1,SQL injection,high,open,CWE-89,src/db.js:2,Input in a query"))).toBe(0);
    expect(state.ledger().findings).toHaveLength(3);
  });

  it("reads SARIF without an agent, and adds without checking on request", async () => {
    const a = agents({ codex: () => YES });
    const file = path.join(tmp(), "other.sarif");
    writeFileSync(file, sarif([{ ruleId: "sqli", file: "src/db.js", line: 2, severity: "8.0" }]));
    expect(await run(file, { verify: false })).toBe(2);
    expect(a.codex.calls).toHaveLength(0);
    expect(state.ledger().findings[0]).toMatchObject({ tool: IMPORT_TOOL, status: "open", severity: "high" });
    expect(io.err()).toContain("1 not checked");
  });

  it("has an agent read a document, and says when there is nothing in it", async () => {
    const found = { findings: [{ id: "PT-1", title: "SQL injection", severity: "high", status: "open", location: "src/db.js:2", cwe: ["CWE-89"], summary: "s" }], facts: [] };
    agents({ codex: (t) => (t.role === "verify" ? YES : JSON.stringify(found)) });
    const file = path.join(tmp(), "pentest.md");
    writeFileSync(file, "# Pentest\nSQL injection in src/db.js\n");
    expect(await run(file)).toBe(2);
    expect(state.ledger().findings).toHaveLength(1);
    expect(state.priorReports().reports).toEqual([]); // that is what `levi context add` is for
    agents({ codex: () => JSON.stringify({ findings: [], facts: [] }) });
    expect(await run(file)).toBe(1);
  });

  it("closes a finding when an agent sees that the changed code no longer has it, and gates a fix the same way", async () => {
    agents({ codex: () => YES });
    await run(csv("P1,SQL injection,high,open,CWE-89,src/db.js:2,x"));
    const patch = (t: AgentTask) => (write(t.ctx.root, { "src/db.js": CODE.replace("'SELECT ' + x", "'SELECT ?', [x]") }), "<status>fixed</status>");
    const cfg = state.config();
    state.saveConfig({ ...cfg, fix: { ...cfg.fix, review: false, retries: 0, regressionTests: { ...cfg.fix.regressionTests, enabled: false } } });
    programs.set("opengrep", () => sarif([]));
    // "Still there" rejects the patch; "gone" lets it pass.
    agents({ codex: (t) => (t.role === "verify" ? YES : patch(t)) });
    expect(await fix(root, {})).toBe(1);
    expect(io.err()).toContain("An agent that checked your change says the problem is still there");
    agents({ codex: (t) => (t.role === "verify" ? NO : patch(t)) });
    expect(await fix(root, {})).toBe(0);

    write(root, { "src/db.js": "exports.r = 1;\n" });
    await recheckHunted(root, state, {});
    expect(state.ledger().findings[0]).toMatchObject({ status: "fixed" });
  });
});

describe("the threat model", () => {
  it("is told about earlier security fixes and advisories", async () => {
    for (const [i, m] of ["fix XSS in the search page", "add dark mode", "Bump lodash to fix CVE-2021-23337", "Close a path traversal in downloads"].entries()) {
      write(root, { "n.txt": String(i) });
      commit(root, m);
    }
    programs.set("gh", (a) =>
      a.at(-1)!.includes("security-advisories") ? JSON.stringify([{ ghsa_id: "GHSA-aaaa-bbbb-cccc", summary: "Login without password", severity: "high", published_at: "2026-02-03T00:00:00Z" }]) : "",
    );
    const h = await securityHistory(root);
    expect(h).toMatch(/commit [0-9a-f]+ \d{4}-\d\d-\d\d: fix XSS in the search page/);
    expect(h).toContain("path traversal in downloads");
    expect(h).toContain("advisory GHSA-aaaa-bbbb-cccc high 2026-02-03: Login without password");
    expect(h).not.toMatch(/dark mode|lodash/);
    programs.set("gh", () => ({ exitCode: 1, stderr: "HTTP 404" }));
    expect(await securityHistory(root)).not.toContain("advisory");
    expect(await securityHistory(tmp())).toBe("");
  });

  const threat = (surface: string[], o: object = {}) => ({
    id: "T1",
    threat: "Orders are read by others",
    stride: ["tampering"],
    actor: "remote_auth",
    surface,
    impact: "high",
    likelihood: "likely",
    status: "unmitigated",
    ...o,
  });
  const entry = (name: string) => ({ name, description: "d", trustBoundary: "b", reach: "internet" });
  const draft = (o: object = {}) => ({
    system: "shop",
    context: "c",
    entryPoints: [entry("Orders API"), entry("Admin page"), entry("Webhook")],
    threats: [threat(["orders api"])],
    deprioritized: [{ threat: "Webhook forgery", reason: "signed" }],
    ...o,
  });

  it("knows which entry points have no threat", () => {
    const tm = (o: object = {}) => ThreatModel.parse({ ...draft(o), provenance: { mode: "bootstrap", date: "2026-01-01" } });
    expect(withoutThreat(tm()).map((e) => e.name)).toEqual(["Admin page"]);
    expect(withoutThreat(tm({ threats: [threat(["POST on the Orders API", "admin page"])] }))).toEqual([]);
  });

  it("asks once about those, and keeps the draft when nothing useful comes back", async () => {
    for (const [answer, threats] of [
      [JSON.stringify({ threats: [threat(["Admin page"], { threat: "An admin action without a role check" })] }), ["T1", "T2"]],
      ["sorry", ["T1"]],
    ] as const) {
      root = repo({ "src/db.js": CODE });
      const a = agents({ codex: (t) => (t.prompt.includes("No threat names these entry points") ? answer : JSON.stringify(draft())) });
      await init(root, { mode: "auto" });
      const asked = a.codex.calls.filter((c) => c.prompt.includes("No threat names these entry points"));
      expect(asked).toHaveLength(1);
      expect(asked[0]!.prompt).toContain("- Admin page [internet]");
      expect(asked[0]!.prompt).not.toContain("- Webhook [");
      expect(new ProjectState(root).threatModel()!.threats.map((t) => t.id)).toEqual(threats);
    }
    expect(git(root, "status", "--porcelain")).toContain(".levi");
  }, 30_000);
});
