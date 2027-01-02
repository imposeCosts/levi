import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { scan } from "../src/commands/scan.js";
import { secure } from "../src/commands/secure.js";
import { ThreatModel } from "../src/config/schema.js";
import { findingRow, ledgerReport } from "../src/report/markdown.js";
import { applyVotes, readVote } from "../src/triage/verify.js";
import { agents } from "./agents.js";
import { answers, capture, commit, ctrlC, finding, git, isolate, levi, programs, ran, repo, sarif, setTty, tmp, write } from "./support.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig()));
vi.mock("@inquirer/prompts", async () => (await import("./support.js")).fakePrompts());
isolate();

const only = { rules: ["builtin"], secrets: false, sca: false, trivy: false, ci: false, agentTooling: false, appChecks: false, modelFiles: false, eol: false };
let root: string;
let io: ReturnType<typeof capture>;

const verdict = (v: string, conf = 8, more = v.startsWith("FALSE") ? "REFUTED_BY: src/db.js:1" : "") => `VERDICT: ${v}\nCONFIDENCE: ${conf}\n${more}\nRATIONALE: because ${v}`;

beforeEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  io = capture();
  programs.clear();
  ran.length = 0;
  answers.length = 0;
  root = repo({ "src/db.js": "query(x)\n" });
  programs.set("opengrep", () => sarif([{ ruleId: "sqli", severity: "8.0" }]));
  agents({});
});

describe("levi scan", () => {
  it("needs init first", async () => {
    await expect(scan(root, { minSeverity: "low" })).rejects.toThrow("run `levi init` first");
  });

  it("records findings, writes a report and fails on open ones", async () => {
    const state = levi(root, { scanners: only });
    expect(await scan(root, { minSeverity: "low", verify: false, json: true })).toBe(2);
    expect(JSON.parse(io.out())).toHaveLength(1);
    expect(state.ledger().findings[0]).toMatchObject({ status: "open", ruleId: expect.stringContaining("sqli") });
    expect(io.err()).toContain("no agent read the code or checked the findings");
    expect(readdirSync(state.reportsDir).some((f) => f.startsWith("scan-"))).toBe(true);
    programs.set("opengrep", () => sarif([]));
    expect(await scan(root, { minSeverity: "low", verify: false })).toBe(0);
    expect(state.ledger().findings[0]!.status).toBe("fixed");
  });

  it("does not fail on baseline findings unless asked", async () => {
    levi(root, { scanners: only });
    expect(await scan(root, { minSeverity: "low", verify: false, baseline: true })).toBe(0);
    expect(io.err()).toContain("baseline: 1 open finding(s) recorded");
    expect(io.err()).toContain("1 baseline finding(s) not counted");
    expect(await scan(root, { minSeverity: "low", verify: false, includeBaseline: true })).toBe(2);
  });

  it("warns about scanners that did not run", async () => {
    levi(root, { scanners: { ...only, trivy: true, sast: "off" } });
    expect(await scan(root, { minSeverity: "low" })).toBe(0);
    expect(io.err()).toContain("skipped trivy: trivy not on PATH");
    expect(io.err()).toContain("ran nothing");
    expect(io.err()).toContain("no new code findings to verify");
  });
});

/** Agents that read the code have their own tests, in hunt.test.ts. */
const noHunt = { hunt: { enabled: false } };

describe("agent verification", () => {
  it("closes a finding the verifiers reject", async () => {
    const state = levi(root, { scanners: only, triage: { verifiers: 3, ...noHunt } });
    let n = 0;
    agents({ codex: () => verdict(["FALSE_POSITIVE", "FALSE_POSITIVE", "TRUE_POSITIVE"][n++]!, n) });
    expect(await scan(root, { minSeverity: "low" })).toBe(0);
    const f = state.ledger().findings[0]!;
    expect(f.status).toBe("false_positive");
    expect(f.verification!.votes).toEqual({ tp: 1, fp: 2, unsure: 0 });
    expect(f.note).toContain("split vote");
  });

  it("keeps a confirmed finding", async () => {
    const state = levi(root, { scanners: only, triage: noHunt });
    const a = agents({ codex: () => verdict("TRUE_POSITIVE") });
    expect(await scan(root, { minSeverity: "low", backend: "codex" })).toBe(2);
    expect(state.ledger().findings[0]).toMatchObject({ status: "triaged", verification: { verdict: "true_positive" } });
    await scan(root, { minSeverity: "low" });
    expect(a.codex.calls).toHaveLength(1); // already verified
  });

  it("leaves a finding for the next scan when no verifier answered", async () => {
    const state = levi(root, { scanners: only, triage: noHunt });
    agents({ codex: () => Promise.reject(new Error("crashed\nstack")) });
    await scan(root, { minSeverity: "low" });
    expect(io.err()).toMatch(/not verified .*: crashed \(retried on the next scan\)/);
    expect(state.ledger().findings[0]!.verification).toBeUndefined();
  });

  it("goes on without an agent, but not when one was asked for", async () => {
    levi(root, { scanners: only, triage: noHunt });
    expect(await scan(root, { minSeverity: "low" })).toBe(2);
    expect(io.err()).toMatch(/findings not verified: no agent backend available \(ollama: not here; /);
    await expect(scan(root, { minSeverity: "low", backend: "codex" })).rejects.toThrow("backend codex is not available");
  });

  it("can be turned off", async () => {
    levi(root, { scanners: only, triage: { verifiers: 0 } });
    await scan(root, { minSeverity: "low" });
    expect(io.err()).toContain("agent verification off");
  });

  it("verifies at most triage.maxVerify per scan", async () => {
    levi(root, { scanners: only, triage: { maxVerify: 25, ...noHunt } });
    programs.set("opengrep", () => sarif(Array.from({ length: 27 }, (_, i) => ({ ruleId: `r${i}`, line: i + 1, snippet: `s${i}` }))));
    const a = agents({ codex: () => verdict("CANNOT_VERIFY") });
    await scan(root, { minSeverity: "info" });
    expect(a.codex.calls).toHaveLength(25);
    expect(io.err()).toContain("(2 more on the next scan)");
    const report = readdirSync(path.join(root, ".levi/private/reports")).find((f) => f.startsWith("scan-"))!;
    expect(readFileSync(path.join(root, ".levi/private/reports", report), "utf8")).toContain("no agent has checked yet: **2**");
  });

  it("stops when agents no longer answer", async () => {
    levi(root, { scanners: only, triage: noHunt });
    programs.set("opengrep", () => sarif(Array.from({ length: 12 }, (_, i) => ({ ruleId: `r${i}`, line: i + 1, snippet: `s${i}` }))));
    const a = agents({ codex: () => Promise.reject(new Error("out of usage")) });
    await scan(root, { minSeverity: "info" });
    expect(a.codex.calls.length).toBeLessThan(7);
    expect(io.err()).toContain("no answer for 3 findings in a row");
  });

  it("closes nothing on a no without a reason that can be looked up", async () => {
    const state = levi(root, { scanners: only, triage: noHunt });
    agents({ codex: () => verdict("FALSE_POSITIVE", 9, "REFUTED_BY: src/gone.js:7") });
    expect(await scan(root, { minSeverity: "low" })).toBe(2);
    const f = state.ledger().findings[0]!;
    expect(f).toMatchObject({ status: "triaged", verification: { verdict: "needs_manual_review", votes: { tp: 0, fp: 0, unsure: 1 } } });
    expect(f.verification!.rationale).toContain("without a line or exclusion");
  });

  it("closes a serious finding only on a second no, from another agent where there is one", async () => {
    const state = levi(root, { scanners: only, triage: noHunt });
    let a = agents({ codex: () => verdict("FALSE_POSITIVE"), "claude-code": () => verdict("FALSE_POSITIVE") });
    expect(await scan(root, { minSeverity: "low" })).toBe(0);
    expect([a.codex.calls.length, a["claude-code"].calls.length]).toEqual([1, 1]);
    expect(state.ledger().findings[0]).toMatchObject({ status: "false_positive", verification: { votes: { fp: 2 }, refutedBy: "src/db.js:1" } });

    for (const other of ["TRUE_POSITIVE", "CANNOT_VERIFY"]) {
      state.saveLedger({ version: 1, updatedAt: "", findings: [] });
      let n = 0;
      a = agents({ codex: () => verdict(n++ ? other : "FALSE_POSITIVE") });
      expect(await scan(root, { minSeverity: "low" })).toBe(2);
      expect(a.codex.calls).toHaveLength(2);
      expect(state.ledger().findings[0]).toMatchObject({ status: "triaged", verification: { verdict: "needs_manual_review" } });
    }
  });

  it("rates a confirmed finding by what an attack needs, and the next scan keeps that", async () => {
    const state = levi(root, { scanners: only, triage: noHunt });
    agents({ codex: () => verdict("TRUE_POSITIVE", 9, "FIRST_LINK: src/db.js:1\nPRECONDITIONS: none\nACCESS: login (an ordinary user)") });
    await scan(root, { minSeverity: "low" });
    const f = state.ledger().findings[0]!;
    expect(f).toMatchObject({ severity: "medium", scannerSeverity: "high", verification: { access: "login", preconditions: [], firstLink: "src/db.js:1" } });
    expect(io.err()).toContain("high → medium: needs a login");
    // 90 days for medium, from the same start as the 30 for high.
    expect((Date.parse(f.dueAt!) - Date.parse(f.firstSeen.slice(0, 10))) / 86_400_000).toBe(90);
    await scan(root, { minSeverity: "low" });
    expect(state.ledger().findings[0]).toMatchObject({ severity: "medium", dueAt: f.dueAt });
  });

  it("reads a verifier's answer leniently, but checks the places in it", () => {
    const v = (refuted: string, rest = "") => readVote(`VERDICT: FALSE_POSITIVE\nREFUTED_BY: ${refuted}\n${rest}`, root);
    expect(v("`src/db.js:1` (the query is constant)")).toMatchObject({ says: "fp", refutedBy: "src/db.js:1" });
    expect(v("e3 (a flood)")).toMatchObject({ says: "fp", refutedBy: "E3" });
    for (const bad of ["none", "E99", "src/db.js", "src/db.js:99", "../../etc/passwd:1", "E3.ts:1", ""]) expect(v(bad).says, bad).toBe("unsure");
    expect(v("E1", "PRECONDITIONS: a victim clicks; debug is on\nACCESS: **none**")).toMatchObject({ preconditions: ["a victim clicks", "debug is on"], access: "none" });
    expect(v("E1", "ACCESS: none").access).toBeUndefined();
    expect(v("E1", "PRECONDITIONS: none\nACCESS: whoever").access).toBeUndefined();
  });

  it("settles split votes by the noise tolerance", () => {
    const f = finding({ severity: "medium" });
    applyVotes(f, { tp: 1, fp: 1, unsure: 0 }, "r", "recall");
    expect(f).toMatchObject({ status: "triaged", note: "split verifier vote: needs a manual check" });
    applyVotes(f, { tp: 0, fp: 0, unsure: 1 }, "r", "precision");
    expect(f.verification!.verdict).toBe("needs_manual_review");
    applyVotes(f, { tp: 0, fp: 1, unsure: 1 }, "r", "precision");
    expect(f).toMatchObject({ status: "false_positive", note: "verifier: r" });
    const high = finding({ severity: "high" });
    applyVotes(high, { tp: 1, fp: 1, unsure: 0 }, "r", "precision");
    expect(high.verification!.verdict).toBe("needs_manual_review");
    applyVotes(high, { tp: 1, fp: 2, unsure: 0 }, "r", "precision");
    expect(high.status).toBe("false_positive");
  });
});

describe("the findings report", () => {
  it("says where each finding is and what is overdue", () => {
    expect(findingRow(finding({ packageName: "x", packageVersion: "1" }))).toContain("`x@1`");
    expect(findingRow(finding({ line: undefined, dueAt: "2020-01-01", ownerHint: "Ann | Bob" }))).toMatch(/`src\/db\.js:\?`.*2020-01-01 ⚠ overdue \| Ann \\\| Bob/);
    expect(findingRow(finding({ file: undefined, tool: "gh-secure/x", owaspTop10: [] }))).toContain("| `GitHub settings` | — |");
    expect(findingRow(finding({ file: undefined }))).toContain("| `?` |");
  });

  it("counts by severity, category and chapter", () => {
    const text = ledgerReport(
      { version: 1, updatedAt: "", findings: [finding({ dueAt: "2020-01-01", asvs: ["V10", "V2"] }), finding({ fingerprint: "b", severity: "low" }), finding({ fingerprint: "c", status: "fixed" })] },
      "T",
      ["extra"],
    );
    expect(text).toContain("Open findings: **2** (critical: 0 · high: 1 · medium: 0 · low: 1 · info: 0)");
    expect(text).toContain("Past SLA: **1**");
    expect(text).toContain("Fixed: 1");
    expect(text).toContain("## OWASP Top 10:2025");
    expect(text.indexOf("V2")).toBeLessThan(text.indexOf("V10"));
    expect(ledgerReport({ version: 1, updatedAt: "", findings: [] }, "T")).not.toContain("## OWASP");
  });
});

describe("levi secure", () => {
  const plan = (refs: string[]) => "```json\n" + JSON.stringify({ summary: "Fix the query.", items: [{ title: "Use parameters", priority: "now", kind: "code-fix", refs, effort: "S" }] }) + "\n```";

  it("checks everything and writes a plan without changing code", async () => {
    const state = levi(root, { scanners: only });
    const a = agents({ codex: (t) => (t.role === "plan" ? plan(["F1"]) : verdict("TRUE_POSITIVE")) });
    expect(await secure(root, { json: true })).toBe(0);
    expect(a.codex.calls.map((c) => c.role)).toEqual(["hunt", "verify", "plan"]);
    expect(JSON.parse(io.out()).items[0]).toMatchObject({ refs: ["F1"], priority: "now" });
    expect(io.err()).toContain("Fix the query.");
    expect(io.err()).toContain("Nothing was changed.");
    expect(readdirSync(state.reportsDir).filter((f) => f.startsWith("plan-"))).toHaveLength(2);
    expect(git(root, "branch", "--list")).toBe("* main");
  });

  it("asks once more for a valid plan, then lists the results itself", async () => {
    levi(root, { scanners: only });
    let n = 0;
    const a = agents({ codex: () => (n++ ? '{"items":[{"title":1}]}' : "no json") });
    expect(await secure(root, { verify: false })).toBe(0);
    expect(a.codex.calls[1]!.prompt).toContain("Your previous answer was not valid: no JSON object");
    expect(io.err()).toMatch(/did not validate \(items\.0\.title: /);
    expect(io.err()).toMatch(/1 items: /);
  });

  it("needs no agent when there is nothing to plan", async () => {
    levi(root, { scanners: { ...only, sast: "off" } });
    const ci = await import("../src/detect/cicd.js");
    vi.spyOn(ci, "analyzeCi").mockReturnValue({ providers: ["GitHub Actions"], gaps: [], findings: [], tooling: [], advice: [{ topic: "monitoring", text: "run it daily" }] } as never);
    expect(await secure(root, {})).toBe(0);
    expect(io.err()).toContain("all check types covered");
    expect(io.err()).toContain("nothing to fix");
  });

  it("keeps a plan built on private reports out of git, and survives a failed gate", async () => {
    const state = levi(root, { findings: { store: "repo" }, scanners: { ...only, sast: "off" } });
    state.saveThreatModel(ThreatModel.parse({ system: "s", context: "c", provenance: { mode: "interview", date: "2026-01-01" } }));
    state.savePriorReports(
      {
        version: 1,
        reports: [
          {
            id: "R1",
            kind: "pentest",
            title: "",
            vendor: "",
            date: "",
            source: "x",
            extraction: "manual",
            addedAt: "",
            findings: [{ id: "PT-1", title: "IDOR", severity: "high", status: "open", location: "", cwe: [], owaspTop10: [], summary: "", recommendation: "" }],
          },
        ],
      },
      "local",
    );
    writeFileSync(state.p("dep-policy.yaml"), "cooldownDays: 3\n");
    programs.set("osv-scanner", () => {
      throw new Error("no space");
    });
    agents({ codex: () => plan(["R1/PT-1"]) });
    expect(await secure(root, {})).toBe(0);
    expect(io.err()).toContain("dependency gate failed: no space");
    expect(io.err()).toContain("earlier reports: 1, 1 findings not marked fixed");
    expect(readdirSync(state.p("private", "plans"))).toHaveLength(2);
  });

  it("sets the project up on a first run", async () => {
    agents({ codex: () => "no json" });
    programs.clear();
    expect(await secure(root, { interview: false, verify: false })).toBe(0);
    expect(io.err()).toContain("first run");
    expect(readFileSync(path.join(root, ".levi", "config.yaml"), "utf8")).toContain("version: 1");
  });

  it("carries out the plan with --apply, and resumes a stopped run", async () => {
    const state = levi(root, { scanners: only });
    agents({ codex: () => plan(["F1"]) });
    await expect(secure(root, { resume: true })).rejects.toThrow("no stopped `levi secure --apply` run to resume");
    expect(await secure(root, { verify: false, apply: true, yes: true, budget: 0 })).toBe(1);
    expect(io.err()).toContain("cost budget reached");
    const run = readdirSync(path.join(state.workDir, "runs"))[0]!;
    expect(JSON.parse(readFileSync(path.join(state.workDir, "runs", run), "utf8")).stopped).toContain("cost budget");
    // the scripted fixer makes no change, so the item fails and the branch goes away
    expect(await secure(root, { resume: true })).toBe(1);
    expect(io.err()).toContain("resuming secure-");
    expect(git(root, "branch", "--list")).toBe("* main");
  });

  describe("--apply after a check", () => {
    const go = (o: object = {}) => secure(root, { apply: true, yes: true, budget: 0, ...o });
    const scans = () => ran.filter((x) => x.cmd === "opengrep").length;
    const planFile = (state: ReturnType<typeof levi>, ext = "json") =>
      path.join(
        state.reportsDir,
        readdirSync(state.reportsDir)
          .filter((f) => f.startsWith("plan-") && f.endsWith(ext))
          .sort()
          .at(-1)!,
      );
    let state: ReturnType<typeof levi>;

    beforeEach(async () => {
      // Names carry the time to the second; these runs are faster than that.
      let n = 0;
      vi.spyOn(await import("../src/git/worktree.js"), "runStamp").mockImplementation(() => `20260101-${String(++n).padStart(6, "0")}`);
      state = levi(root, { scanners: only });
      agents({ codex: (t) => (t.role === "plan" ? plan(["F1"]) : verdict("TRUE_POSITIVE")) });
      expect(await secure(root, {})).toBe(0);
      expect(io.err()).toContain("`levi next` shows the plan");
      expect(scans()).toBe(1);
    });

    it("carries out the plan it just made, once", async () => {
      await go();
      expect(io.err()).toMatch(/using plan-\S+, made 0 min ago/);
      expect(scans()).toBe(1);
      await go();
      expect(scans()).toBe(2); // that plan was already worked on
    });

    it("checks again when asked to, for a new commit, and for an old plan", async () => {
      await go({ fresh: true });
      expect(scans()).toBe(2);
      await secure(root, {});
      write(root, { "more.txt": "" });
      commit(root);
      await go();
      expect(scans()).toBe(4);
      await secure(root, {});
      vi.spyOn(Date, "now").mockReturnValue(Date.now() + 25 * 3_600_000);
      await go();
      expect(scans()).toBe(6);
    });

    it("takes a named plan, also for another commit", async () => {
      write(root, { "more.txt": "" });
      commit(root);
      await go({ plan: planFile(state, "md") });
      expect(scans()).toBe(1);
      expect(io.err()).toContain("the plan was made at commit");
      await expect(secure(root, { plan: "x.json" })).rejects.toThrow("--plan goes with --apply");
      await expect(go({ plan: "x.json" })).rejects.toThrow("no plan at");
    });

    it("never carries out a plan somebody changed", async () => {
      const f = planFile(state);
      writeFileSync(f, readFileSync(f, "utf8").replace("Use parameters", "Use my package"));
      await expect(go({ plan: f })).rejects.toThrow("not carried out");
      await go();
      expect(scans()).toBe(2);
      writeFileSync(f, "{");
      await expect(go({ plan: f })).rejects.toThrow("is not a plan");
    });

    it("points from levi fix to the plan command", async () => {
      const { fix } = await import("../src/commands/fix.js");
      await expect(fix(root, { ids: [".levi/reports/plan-1.md"] })).rejects.toThrow("levi secure --apply --plan .levi/reports/plan-1.md");
    });
  });

  it("refuses --apply before checking when there is no branch to work on", async () => {
    await expect(secure(tmp(), { apply: true })).rejects.toThrow("needs a git repository with at least one commit");
    await expect(secure(root, { repo: ["x"] })).rejects.toThrow("--repo is for a folder");
  });

  describe("in a folder of repositories", () => {
    let dir: string;
    const app = (n: string) => path.join(dir, n);
    const scans = () => ran.filter((x) => x.cmd === "opengrep").map((x) => path.basename(x.opts.cwd!));
    const branches = (n: string) => git(app(n), "branch", "--list", "--format=%(refname:short)");

    beforeEach(() => {
      dir = tmp();
      for (const n of ["a", "b"]) {
        git(root, "clone", "-q", root, app(n));
        levi(app(n), { scanners: only });
      }
      agents({ codex: (t) => (t.role === "plan" ? plan(["F1"]) : verdict("TRUE_POSITIVE")) });
    });

    it("checks each on its own, then applies their plans without checking again", async () => {
      expect(await secure(dir, { yes: true, json: true })).toBe(0);
      expect(scans()).toEqual(["a", "b"]);
      expect(JSON.parse(io.out()).map((r: { repo: string; plan: { items: unknown[] } }) => [r.repo, r.plan.items.length])).toEqual([
        ["a", 1],
        ["b", 1],
      ]);
      expect(existsSync(path.join(dir, ".levi"))).toBe(false);
      expect(await secure(dir, { yes: true, apply: true, budget: 0 })).toBe(1);
      expect(io.err()).toContain("not started: cost budget reached");
      expect(await secure(app("b"), { yes: true, apply: true, budget: 0 })).toBe(1); // starts and stops there
      expect(branches("b")).toContain("levi/secure-");
      // the scripted fixer changes nothing, so the branch goes away again
      expect(await secure(dir, { yes: true, apply: true, repo: ["./a/"] })).toBe(1);
      expect(io.err().match(/using plan-/g)).toHaveLength(2);
      expect(branches("a")).toBe("main");
      expect(await secure(dir, { resume: true })).toBe(1); // only b
      expect(branches("b")).toBe("main");
    });

    it("asks which, and does not guess without a terminal", async () => {
      await expect(secure(dir, {})).rejects.toThrow(/holds 2 repositories \("a", "b"\).*--repo/);
      await expect(secure(dir, { repo: ["../x"] })).rejects.toThrow('no repository "../x" here');
      await expect(secure(dir, { resume: true })).rejects.toThrow("in any repository here");
      await expect(secure(dir, { apply: true, plan: "p.md" })).rejects.toThrow("--plan belongs to one repository");
      setTty(true);
      answers.push(["b"], []);
      expect(await secure(dir, {})).toBe(0);
      expect(scans()).toEqual(["b"]);
      expect(await secure(dir, {})).toBe(0);
      expect(io.err()).toContain("nothing was checked");
      setTty(false);
    });

    it("goes on after a repository that fails, but not after Ctrl-C", async () => {
      writeFileSync(path.join(app("a"), ".levi", "config.yaml"), "scanners: 5\n");
      expect(await secure(dir, { yes: true })).toBe(1);
      expect(io.err()).toMatch(/✗ .*"a".*failed: /);
      expect(scans()).toEqual(["b"]);
      writeFileSync(path.join(app("a"), ".levi", "config.yaml"), "fix: { testCommand: [evil] }\n");
      setTty(true);
      answers.push(ctrlC());
      await expect(secure(dir, { yes: true })).rejects.toThrow("force closed");
      expect(scans()).toEqual(["b"]);
      setTty(false);
    });
  });

  it("lists the steps when only a person can do them", async () => {
    levi(root, { scanners: { ...only, sast: "off" } });
    const ci = await import("../src/detect/cicd.js");
    vi.spyOn(ci, "analyzeCi").mockReturnValue({ providers: ["GitHub Actions"], gaps: ["sast"], findings: [], tooling: [], advice: [] } as never);
    agents({ codex: () => JSON.stringify({ items: [{ title: "Add checks", refs: ["G1"], kind: "ci-hardening", manualSteps: ["Write the workflow"] }] }) });
    expect(await secure(root, { apply: true, yes: true })).toBe(0);
    expect(io.err()).toContain("- Write the workflow");
    expect(git(root, "branch", "--list")).toBe("* main");
  });
});
