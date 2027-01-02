import { runSuite } from "../fix/run-tests.js";
import { detectWorkspaces, workspaceOf, workspaceTestCommand } from "../detect/workspaces.js";
import path from "node:path";
import type { AgentResult, Backend } from "../agents/backend.js";
import { difficulty } from "../agents/difficulty.js";
import { recordOutcome, type Told } from "../agents/outcomes.js";
import { backendFor, classifyFailure, ladder, picksPerFinding } from "../agents/router.js";
import { field, tag } from "../agents/parse.js";
import { fixPrompt, fixSystem, reviewPrompt, reviewSystem, threatContext } from "../agents/prompts.js";
import { limitNotice } from "../agents/usage-limit.js";
import type { BackendName, Config, LedgerEntry, Severity } from "../config/schema.js";
import { severityRank } from "../config/schema.js";
import { ProjectState } from "../config/state.js";
import { changedFiles, commitAll, commitCount, createWorktree, discardChanges, exportPatches, isDirty, removeWorktree, runStamp, workingDiff, type Worktree } from "../git/worktree.js";
import { explained, idOf, prBody } from "../git/pr.js";
import { openDraftPr, inOpenPulls } from "../git/pull-request.js";
import { ledgerReport } from "../report/markdown.js";
import { type RegressionTestResult, writeRegressionTest } from "../testgen/writer.js";
import { nextSteps } from "../fix/next-steps.js";
import { neverFixed, scopeViolations } from "../fix/scope.js";
import { type AttackTests, attacks, attackWithTests, repeatAttack, sourceOf } from "../fix/attack.js";
import { acceptsOptions } from "../fix/option-injection.js";
import { countReviews, type Reviewed, reviewedBy, reviewNote } from "../fix/reviewed.js";
import { rescanFiles } from "../scanners/run.js";
import { browserUnavailable, withApp } from "../browser/app.js";
import type { Proof } from "../browser/script.js";
import { inBrowser, prove, replay } from "../triage/browser.js";
import { hasNoRule, stillThere } from "../triage/hunt.js";
import { openFindings } from "../triage/ledger.js";
import type { ToolContext } from "../tools/registry.js";
import { agentBadge } from "../util/agent-ui.js";
import { log, plain } from "../util/log.js";

export interface FixOptions {
  backend?: BackendName;
  ids?: string[];
  minSeverity?: Severity;
  max?: number;
  pr?: boolean;
  keepWorktree?: boolean;
}

export interface Attempt {
  fingerprint: string;
  title: string;
  location: string;
  outcome: "committed" | "false_positive" | "not_fixable" | "rejected" | "error";
  commit?: string;
  attempts: number;
  detail: string;
  rationale?: string;
  testNote?: string;
  regressionTest?: RegressionTestResult;
  /** What a browser showed before and after the patch, when browser.start is set. */
  browser?: string;
  /** What came of looking for a way around the patch. Can describe an attack, so it stays in the local report. */
  attack?: string;
  /** Set on a committed fix. */
  reviewed?: Reviewed;
}

export async function fix(root: string, opts: FixOptions): Promise<number> {
  const state = new ProjectState(root);
  if (!state.exists()) throw new Error("run `levi init` and `levi scan` first");
  const cfg = state.config();
  const ledger = state.ledger();
  const minSev = opts.minSeverity ?? cfg.fix.minSeverity;

  const planArg = opts.ids?.find((id) => /(^|\/)plan-[\w-]+\.(md|json)$/.test(id));
  if (planArg) throw new Error(`${planArg} is a plan, not a finding: carry it out with \`levi secure --apply --plan ${planArg}\``);

  // Dependencies are handled by `levi deps`.
  let targets = fixableFindings(openFindings(ledger));
  if (opts.ids?.length) targets = targets.filter((f) => opts.ids!.some((id) => f.fingerprint.startsWith(id)));
  else targets = targets.filter((f) => severityRank(f.severity) >= severityRank(minSev));
  // An open pull request that fixes it already: do not pay for the same work again, unless you name the finding.
  if (!opts.ids?.length && targets.length) {
    const pulls = await inOpenPulls(root);
    const waiting = targets.filter((f) => pulls.has(idOf(f.fingerprint)));
    for (const f of waiting)
      log.info(`  skipped ${f.file}:${f.line ?? "?"} ${f.title}: ${pulls.get(idOf(f.fingerprint))!.url} fixes it and is open (levi fix ${f.fingerprint.slice(0, 20)} does it anyway)`);
    targets = targets.filter((f) => !waiting.includes(f));
  }
  targets = targets.sort((a, b) => severityRank(b.severity) - severityRank(a.severity)).slice(0, opts.max ?? cfg.fix.maxFindings);
  if (targets.length === 0) {
    const asked = opts.ids ? openFindings(ledger).filter((f) => f.file && neverFixed(f.file) && opts.ids!.some((id) => f.fingerprint.startsWith(id))) : [];
    if (asked.length) {
      log.warn(`no agent may change ${[...new Set(asked.map((f) => f.file))].join(", ")}. \`levi secure --apply\` makes the changes there that need no agent; the rest is yours:`);
      for (const f of asked) log.info(`  ${f.file}: ${f.message}`);
      return 1;
    }
    log.ok("nothing to fix");
    return 0;
  }

  if (await isDirty(root)) log.warn("you have uncommitted changes: the fix branch starts from HEAD and will not include them");
  const backends = await fixBackends(cfg, opts.backend);
  const { backend, reviewer, tester } = backends;
  const stamp = runStamp();
  const wt = await createWorktree(root, state.workDir, `${cfg.output.branchPrefix}fix-${stamp}`, cfg.fix.worktreeDir);
  log.step(`fixing ${targets.length} finding(s) with ${agentBadge(backend.name)} on branch ${wt.branch}`);
  const { results, baselineTestsPass } = await fixFindings(state, wt, targets, backends);

  const committed = await commitCount(wt.path, wt.base);
  const reviewed = countReviews(results.map((r) => r.reviewed));
  const reviews = reviewNote(reviewed);
  if (reviewed.same) log.warn(reviews.replaceAll("**", ""));
  const lines = results.map(
    (r) =>
      `| ${r.outcome} | ${r.title.replace(/\|/g, "\\|").slice(0, 80)} | \`${r.location}\` | ${r.commit ?? "—"} | ${r.attempts} | ${regressionCell(r.regressionTest)} | ${(r.rationale ?? r.detail).replace(/\|/g, "\\|").replace(/\n/g, " ").slice(0, 200)} |`,
  );
  const rotate = results.some((r) => r.location && /secret|gitleaks/i.test(r.title + r.detail));
  const runSection = [
    `## This run`,
    "",
    `- Backends: fix ${backend.name}, review ${reviewer.name}, tests ${tester.name}`,
    `- Branch: \`${wt.branch}\` (${committed} commit${committed === 1 ? "" : "s"} on top of ${wt.base.slice(0, 10)})`,
    `- Every patch: rescanned, ${cfg.fix.regressionTests.enabled ? `regression test written by a separate agent (kept only if it fails without the patch${cfg.fix.regressionTests.required ? "; required" : ""}), ` : ""}tests ${baselineTestsPass === true ? "passed" : "not gated"}`,
    `- Review: ${reviews || (cfg.fix.review ? "no patch was accepted" : "not reviewed (`fix.review` is off)")}`,
    "",
    ...(results.some((r) => r.browser) ? [...results.filter((r) => r.browser).map((r) => `- In a browser, \`${r.location}\`: ${r.browser!.replace(/\s+/g, " ")}`), ""] : []),
    ...(results.some((r) => r.attack) ? [...results.filter((r) => r.attack).map((r) => `- Attack on the patch, \`${r.location}\`: ${r.attack!.replace(/\s+/g, " ")}`), ""] : []),
    "| outcome | finding | location | commit | attempts | regression test | notes |",
    "|---|---|---|---|---|---|---|",
    ...lines,
    "",
    ...(rotate ? ["> Removing a secret from code does not make it safe: **rotate any exposed credential.**", ""] : []),
  ];

  if (committed > 0 && cfg.output.patches) {
    const dir = path.join(state.reportsDir, `patches-${stamp}`);
    const files = await exportPatches(wt.path, wt.base, dir);
    runSection.push(`Patches: ${files.map((f) => `\`${path.relative(root, f)}\``).join(", ")}`, "");
  }

  const body =
    committed > 0
      ? await prBody(
          wt.path,
          wt.base,
          wt.branch,
          [
            `Each patch was rescanned${baselineTestsPass === true ? ", passed the tests" : "; **the project's own test suite did not check it**"}.${reviews ? ` ${reviews}` : ""}`,
            ...(rotate ? ["Removing a secret from code does not make it safe: **rotate any exposed credential.**"] : []),
          ],
          state.ledger().findings,
        )
      : "";
  let prOpened = false;
  if (committed > 0 && (opts.pr ?? cfg.output.draftPr)) {
    try {
      const url = await openDraftPr(wt.path, { branch: wt.branch, title: `levi: security fixes (${committed})`, body, since: wt.base, findings: state.ledger().findings });
      log.ok(`draft PR: ${url}`);
      runSection.push(`Draft PR: ${url}`, "");
      prOpened = true;
    } catch (e) {
      log.warn(`draft PR not opened: ${(e as Error).message}`);
    }
  }

  const reportPath = state.writeReport(`fix-${stamp}.md`, ledgerReport(state.ledger(), "levi fix", runSection));
  log.ok(`report: ${reportPath}`);

  if (!opts.keepWorktree) await removeWorktree(root, wt, committed === 0);
  if (committed > 0) {
    log.ok(`${committed} fix(es) committed on branch ${wt.branch}`);
    await nextSteps({ root, branch: wt.branch, base: wt.base, body, commits: committed, prOpened });
  } else log.warn("no fixes were committed (your current branch is unchanged)");
  return committed > 0 ? 0 : 1;
}

export interface FixBackends {
  backend: Backend;
  reviewer: Backend;
  tester: Backend;
  /** levi picks the model for each finding (agents.routing). */
  perFinding?: boolean;
  /** -b: this backend for everything. */
  override?: BackendName;
}

/** The fixer, a reviewer on another backend where possible, and the regression-test writer. */
export async function fixBackends(cfg: Config, override?: BackendName): Promise<FixBackends> {
  const backend = await backendFor("fix", cfg, { override });
  // A second opinion from another model where there is one; regression tests are a light task.
  const reviewer = cfg.fix.review ? await backendFor("review", cfg, { override, avoid: [backend.name] }) : backend;
  const tester = await backendFor("test", cfg, { override });
  return { backend, reviewer, tester, perFinding: picksPerFinding(cfg, override), override };
}

/**
 * Fix `targets` one by one in an existing worktree, committing each patch that passes every
 * gate, and record the outcome in the ledger. Used by `levi fix` and `levi secure --apply`.
 * `paused` is why the run stopped early because no agent could run, when it did.
 */
export async function fixFindings(
  state: ProjectState,
  wt: Worktree,
  targets: LedgerEntry[],
  backends: FixBackends,
  o: { baselineTestsPass?: boolean | null; onResult?: (r: Attempt) => void; stop?: () => string | null } = {},
): Promise<{ results: Attempt[]; baselineTestsPass: boolean | null; paused: string | null }> {
  const cfg = state.config();
  const ctx: ToolContext = { root: wt.path, cfg, depPolicy: state.depPolicy(), workDir: state.workDir };
  const context = threatContext(state.threatModel(), state.project(), state.priorReports().reports);
  const baselineTestsPass = o.baselineTestsPass !== undefined ? o.baselineTestsPass : await testsPass(wt.path, cfg);
  if (o.baselineTestsPass === undefined && baselineTestsPass === false) log.warn("tests already fail on HEAD: test results will not gate patches");

  const ledger = state.ledger();
  const known = new Set(ledger.findings.map((e) => e.fingerprint));
  const results: Attempt[] = [];
  let blocked = 0;
  let paused: string | null = null;
  // Monorepos: each finding is gated on its own package's tests, with that package's own baseline.
  const workspaces = cfg.fix.workspaceTests ? detectWorkspaces(wt.path) : [];
  const pms = state.project().packageManagers;
  const packageBaseline = new Map<string, boolean | null>();
  for (const f of targets) {
    const why = o.stop?.();
    if (why) {
      log.warn(`stopping: ${why}`);
      break;
    }
    const w = f.file ? workspaceOf(workspaces, f.file) : null;
    const pkgCmd = w ? workspaceTestCommand(w, pms) : null;
    let runCfg = cfg;
    let gate = baselineTestsPass === true;
    if (pkgCmd) {
      runCfg = { ...cfg, fix: { ...cfg.fix, testCommand: pkgCmd } };
      const key = pkgCmd.join(" ");
      if (!packageBaseline.has(key)) packageBaseline.set(key, await testsPass(wt.path, runCfg));
      gate = packageBaseline.get(key) === true;
      log.debug(`${f.file}: gating on ${key}`);
    }
    const d = difficulty(f, hasNoRule(f));
    const fixers = backends.perFinding ? await ladder("fix", cfg, d.level) : [backends.backend];
    const testers = backends.perFinding ? await ladder("test", cfg, d.level) : [backends.tester];
    if (backends.perFinding) log.info(`  ${fixers.length > 1 ? "lighter model first" : "strong model"}: ${d.why}`);
    // The reviewer is always a strong one, and another than the author's where there is one.
    const reviewerFor = async (wrote: BackendName) => (backends.perFinding && cfg.fix.review ? backendFor("review", cfg, { avoid: [wrote] }) : backends.reviewer);
    const attackerFor = (wrote: BackendName) => backendFor("attack", cfg, { override: backends.override, avoid: [wrote] });
    const tell = (t: Told) => recordOutcome(state, f, d.level, t);
    const r = await fixOne(f, { fixers, testers, reviewerFor, attackerFor, tell, ctx: { ...ctx, cfg: runCfg }, cfg: runCfg, context, stateRoot: state.root, gateOnTests: gate, known });
    results.push(r);
    const mark = r.outcome === "committed" ? "✓" : r.outcome === "false_positive" ? "·" : "✗";
    log.info(`  ${mark} ${r.outcome.padEnd(14)} ${r.location} ${r.title.slice(0, 60)}${r.outcome !== "committed" ? ` — ${r.detail.slice(0, 120)}` : ""}`);
    const entry = ledger.findings.find((e) => e.fingerprint === f.fingerprint);
    if (entry && r.outcome === "committed") {
      entry.status = "triaged";
      entry.fix = { branch: wt.branch, commit: r.commit };
      entry.note = `patched on ${wt.branch}; marked fixed by the next scan after merge`;
    } else if (entry && r.outcome === "false_positive") {
      entry.note = `fix agent: likely false positive — ${r.rationale ?? r.detail}`.slice(0, 500);
    }
    state.saveLedger(ledger);
    o.onResult?.(r);
    // Two findings in a row that every backend refused for its usage or its login:
    // pause the run instead of walking the rest of the list with the same failure.
    const kind = r.outcome === "error" ? classifyFailure(r.detail) : "other";
    if (kind === "rate_limit" || kind === "auth") {
      if (++blocked >= 2) {
        const left = targets.length - results.length;
        paused = kind === "rate_limit" ? "every agent backend is out of usage" : "no agent backend could log in";
        log.warn(`pausing: ${paused} — ${left} finding${left === 1 ? "" : "s"} left, not attempted`);
        log.info(
          kind === "rate_limit"
            ? "run `levi fix` again once the limit resets, or name a backend that has usage left: levi fix -b <backend>"
            : "check `levi doctor`, fix the login, then run `levi fix` again",
        );
        break;
      }
    } else blocked = 0;
  }
  return { results, baselineTestsPass, paused };
}

/** Code findings a fix agent can work on: in a file it may change, not a dependency, not a false positive. */
export function fixableFindings(entries: LedgerEntry[]): LedgerEntry[] {
  // End-of-life runtimes are upgrades (`levi upgrade`), not code fixes.
  return entries.filter((f) => !f.packageName && f.file && !neverFixed(f.file) && !f.ruleId.startsWith("levi.eol.") && f.verification?.verdict !== "false_positive");
}

function regressionCell(t: RegressionTestResult | undefined): string {
  if (!t) return "—";
  if (t.status === "verified") return `✓ ${t.files.map((f) => `\`${f}\``).join(", ")}`;
  return `${t.status}: ${t.detail.replace(/\|/g, "\\|").slice(0, 80)}`;
}

/**
 * Gate 2: is the finding still reported after the patch? Fingerprints follow the
 * flagged code, not its line, so the same fingerprint anywhere in the file means
 * the code was moved, not fixed. Same rule within 15 lines covers findings whose
 * fingerprint has no code in it (secrets) or whose flagged line was only reworded.
 */
export function stillReported<T extends { fingerprint: string; ruleId: string; file?: string; line?: number }>(
  f: { fingerprint: string; ruleId: string; file?: string; line?: number },
  after: T[],
): T | undefined {
  return after.find((x) => x.file === f.file && x.fingerprint === f.fingerprint) ?? after.find((x) => x.ruleId === f.ruleId && x.file === f.file && Math.abs((x.line ?? 0) - (f.line ?? 0)) <= 15);
}

/** For a commit subject: cut between words. */
const shortTitle = (t: string) => (t.length <= 72 ? t : `${t.slice(0, 71).replace(/\s+\S*$/, "")}…`);

export async function testsPass(cwd: string, cfg: Config): Promise<boolean | null> {
  return (await runSuite(cwd, cfg)).ok;
}

async function fixOne(
  f: LedgerEntry,
  env: {
    fixers: Backend[];
    testers: Backend[];
    reviewerFor: (wrote: BackendName) => Promise<Backend>;
    attackerFor: (wrote: BackendName) => Promise<Backend>;
    tell: (t: Told) => void;
    ctx: ToolContext;
    cfg: Config;
    context: string;
    stateRoot: string;
    gateOnTests: boolean;
    known: Set<string>;
  },
): Promise<Attempt> {
  const { ctx, cfg } = env;
  const cwd = ctx.root;
  const base: Attempt = { fingerprint: f.fingerprint, title: f.title, location: `${f.file}:${f.line ?? "?"}`, outcome: "error", attempts: 0, detail: "" };
  let feedback: string | undefined;
  let toldOptions = false;
  // Secrets have no behaviour to test; everything else gets a separate test writer.
  const separateTests = cfg.fix.regressionTests.enabled && f.tool !== "gitleaks";
  let regression: RegressionTestResult | undefined;
  // What the target file already reports before any edit: those are not "introduced" by the patch.
  const before = await rescanFiles(cwd, cfg, ctx.workDir, [f.file!]);
  const preexisting = new Set([...env.known, ...before.findings.map((x) => x.fingerprint)]);
  const preexistingRules = new Map<string, number>();
  for (const x of before.findings) preexistingRules.set(`${x.ruleId}|${x.file}`, (preexistingRules.get(`${x.ruleId}|${x.file}`) ?? 0) + 1);

  // The exploit as it works in a browser on the code before the patch: the patch has to stop it.
  let proof: Proof | null = null;
  // Attacks that got past an earlier patch: the next one has to stop these as well.
  const bypasses: Proof[] = [];
  let bypassTests: AttackTests | null = null;
  if (cfg.browser.start?.length && inBrowser(f)) {
    try {
      const no = await browserUnavailable(env.stateRoot, cfg);
      if (no) throw new Error(no);
      const backend = await backendFor("browser", cfg);
      const shown = await withApp(cwd, cfg, (page) => prove(page, f, { backend, ctx, stateRoot: env.stateRoot, context: env.context }));
      proof = shown.proof;
      base.browser = proof ? undefined : `not shown before the patch, so not checked after it: ${shown.why}`;
    } catch (e) {
      base.browser = `not checked: ${(e as Error).message.slice(0, 300)}`;
    }
    log.info(`  browser: ${proof ? "the exploit works on the code as it is" : base.browser}`);
  }

  // The question about options is levi's own and does not use up a retry; neither does a lighter model's try.
  const last = () => cfg.fix.retries + (toldOptions ? 1 : 0) + env.fixers.length - 1;
  for (let attempt = 0; attempt <= last(); attempt++) {
    base.attempts = attempt + 1;
    const backend = env.fixers[Math.min(attempt, env.fixers.length - 1)]!;
    // Only a strong model has the last word: when a lighter one gives up, the next takes over.
    const goOn = attempt < env.fixers.length - 1;
    if (attempt > 0 && attempt === env.fixers.length - 1) log.info("  ↑ now the strong model");
    let run: AgentResult | undefined;
    let by: AgentResult | undefined;
    const tell = (result: Told["result"], check?: Told["check"]) => env.tell({ role: "fix", attempt: attempt + 1, result, check, run });
    try {
      run = await backend.run({
        role: "fix",
        // Every backend but Cursor edits through levi's edit_file.
        system: fixSystem(backend.name !== "cursor", separateTests),
        prompt: fixPrompt(f, env.context, feedback),
        ctx,
        stateRoot: env.stateRoot,
        label: `${f.fingerprint.slice(0, 16)} ${f.ruleId} ${f.file ?? ""}:${f.line ?? ""} attempt ${attempt + 1}`,
      });
    } catch (e) {
      await discardChanges(cwd);
      tell("error", "agent-error");
      if (goOn) continue;
      return { ...base, outcome: "error", detail: (e as Error).message };
    }
    const { text, backend: wrote } = run;
    const status = (tag(text, "status") ?? "").toLowerCase();
    const rationale = tag(text, "rationale");
    const testNote = tag(text, "test_note");
    const files = await changedFiles(cwd);

    // An agent whose usage is spent answers with a notice instead of work ("You've hit
    // your 5-hour limit · resets …"). That is an error, not a verdict on the finding.
    if (!status && files.length === 0) {
      const notice = limitNotice(text);
      if (notice) {
        await discardChanges(cwd);
        tell("error", "agent-error");
        if (goOn) continue;
        return { ...base, outcome: "error", detail: notice };
      }
    }

    if (status.startsWith("false") || status.startsWith("not_fixable") || files.length === 0) {
      await discardChanges(cwd);
      const outcome = status.startsWith("false") ? "false_positive" : "not_fixable";
      tell(outcome, files.length === 0 && !status ? "no-change" : undefined);
      if (goOn) continue;
      return { ...base, outcome, detail: files.length === 0 && !status ? "agent made no changes" : (tag(text, "root_cause") ?? status), rationale };
    }

    // Gate 1: scope — no dependency, CI or levi-state changes
    const forbidden = scopeViolations(cwd, f.file!, files);
    if (forbidden.length) {
      feedback = `You changed files outside what a fix may touch (${forbidden.join(", ")}). Change only ${f.file} and code in its package, plus tests. Never change dependency manifests, lockfiles, CI, build scripts, scanner or agent configuration, or .levi. Fix the code without adding dependencies.`;
      tell("rejected", "scope");
      await discardChanges(cwd);
      continue;
    }

    // Gate 2: the finding must be gone and no new finding introduced
    const { findings: after, failed } = await rescanFiles(cwd, cfg, ctx.workDir, [...new Set([f.file!, ...files])]);
    // Fail closed: if the scanner that produced this finding could not run, nothing is verified.
    // A rule is verifiable as long as its own pack ran ("levi.*" is the builtin one).
    const producerFailed = failed.find((x) => {
      if (x.tool === "gitleaks" || f.tool === "gitleaks") return x.tool === f.tool;
      const pack = f.rulePack ?? (f.ruleId.startsWith("levi.") ? "builtin" : undefined);
      if (pack && x.configs && !x.configs.includes(pack)) return false;
      return true;
    });
    if (producerFailed) {
      await discardChanges(cwd);
      tell("error", "rescan");
      return { ...base, outcome: "error", detail: `could not re-scan to verify the fix: ${producerFailed.tool}: ${producerFailed.reason.slice(0, 200)}`, rationale };
    }
    const still = stillReported(f, after);
    // New = a fingerprint not seen before the edit, in a rule/file that now reports more than it did.
    // (Fingerprints follow the flagged code, not its line number, so unchanged code that moved is not new.)
    const key = (x: { ruleId: string; file?: string }) => `${x.ruleId}|${x.file}`;
    const afterRules = new Map<string, number>();
    for (const x of after) afterRules.set(key(x), (afterRules.get(key(x)) ?? 0) + 1);
    const grew = (x: { ruleId: string; file?: string }) => (afterRules.get(key(x)) ?? 0) > (preexistingRules.get(key(x)) ?? 0) - (key(x) === key(f) ? 1 : 0);
    const introduced = after.filter((x) => x !== still && files.includes(x.file ?? "") && severityRank(x.severity) >= severityRank("medium") && !preexisting.has(x.fingerprint) && grew(x));
    if (still || introduced.length) {
      feedback = [
        still ? `The scanner still reports ${f.ruleId} at ${still.file}:${still.line}.` : "",
        introduced.length ? `Your change introduced: ${introduced.map((x) => `${x.ruleId} at ${x.file}:${x.line}`).join("; ")}.` : "",
      ].join(" ");
      tell("rejected", "rescan");
      await discardChanges(cwd);
      continue;
    }

    const reviewer = await env.reviewerFor(wrote);

    // No scanner rule stands behind what an agent found by reading, or a report says, so an agent looks at the patched code.
    if (hasNoRule(f)) {
      let now: Awaited<ReturnType<typeof stillThere>>;
      try {
        now = await stillThere(reviewer, f, env.context, ctx, env.stateRoot);
      } catch (e) {
        await discardChanges(cwd);
        tell("error", "recheck");
        return { ...base, outcome: "error", detail: `could not check whether the fix works: ${(e as Error).message}`, rationale };
      }
      // "Not sure" is not a pass.
      if (now.answer !== "no") {
        feedback = `An agent that checked your change ${now.answer === "yes" ? "says the problem is still there" : "could not confirm that the problem is gone"}: ${now.why.slice(0, 800)}`;
        tell("rejected", "recheck");
        await discardChanges(cwd);
        continue;
      }
    }

    // Asked once: the value may never reach a program as an argument of its own.
    const loose = !toldOptions ? acceptsOptions(f.cwe, await workingDiff(cwd)) : null;
    if (loose) {
      toldOptions = true;
      feedback = `Your change is right in general, but the pattern ${loose} accepts a value that starts with "-" (such as "-V" or "--help"), which a program reads as an option. Make the first character something else, or put "--" before the value if the program supports it. Keep the rest of the fix. If the value never reaches a program, say so in <rationale>.`;
      tell("rejected", "options");
      await discardChanges(cwd);
      continue;
    }

    // The change itself, before a separate agent adds its test.
    const patch = await workingDiff(cwd);

    // Gate 3: a separate agent writes a regression test; it must fail without the patch and pass with it
    if (separateTests) {
      regression = await writeRegressionTest(f, {
        backend: env.testers[0]!,
        stronger: env.testers[1],
        tell: env.tell,
        ctx,
        stateRoot: env.stateRoot,
        fixFiles: files,
        diff: patch,
        hint: bypassTests ? `${testNote ?? ""}\n\nAn earlier patch stopped the obvious input and not this one. Cover it too, in your own words:\n${sourceOf(bypassTests, "attack")}` : testNote,
        suiteGreenOnHead: env.gateOnTests,
      });
      if (regression.status !== "verified" && cfg.fix.regressionTests.required) {
        feedback = `No regression test could prove this patch (${regression.detail}). Keep the vulnerable entry point callable with the same signature, so a test can show the bug before and the fix after.`;
        tell("rejected", "regression-test");
        await discardChanges(cwd);
        if (attempt === last()) return { ...base, outcome: "rejected", detail: `no verified regression test: ${regression.detail}`, rationale, regressionTest: regression };
        continue;
      }
    }

    // Gate 4: the whole suite (only when it passed before the change)
    if (env.gateOnTests) {
      const ok = await testsPass(cwd, cfg);
      if (ok === false) {
        feedback = "The test suite fails with your change. Fix the regression (or your new test) without weakening the security fix.";
        tell("rejected", "tests");
        await discardChanges(cwd);
        continue;
      }
    }

    // The exploit that worked in a browser must fail now, and normal use of the page still work
    if (proof) {
      const p = proof;
      const wrong = await withApp(cwd, cfg, async (page) => {
        for (const x of [p, ...bypasses]) {
          const no = await replay(page, x);
          if (no) return no;
        }
        return null;
      }).catch((e: Error) => `With your change the app could not be checked in a browser, which worked before: ${e.message.slice(0, 600)}`);
      if (wrong) {
        feedback = wrong;
        tell("rejected", "browser");
        await discardChanges(cwd);
        continue;
      }
      base.browser = "the exploit worked before the patch and fails with it; normal use of the page works";
    }

    // Another agent looks for a way around the patch. Only one that levi has seen working rejects it.
    let attackLine = "";
    const again = bypassTests ? await repeatAttack(cwd, cfg, bypassTests) : null;
    if (again) {
      feedback = again;
      base.attack = "an attack that got past an earlier patch was not stopped by the next one";
      tell("rejected", "attack");
      await discardChanges(cwd);
      continue;
    }
    if (attacks(cfg, f) && (proof || regression?.status === "verified")) {
      const where = proof ? "in a browser" : "with a test";
      try {
        const attacker = await env.attackerFor(wrote);
        const change = await workingDiff(cwd);
        let past: string | null = null;
        let suspected: string | undefined;
        if (proof) {
          const stopped = [proof, ...bypasses];
          const r = await withApp(cwd, cfg, (page) => prove(page, f, { backend: attacker, ctx, stateRoot: env.stateRoot, context: env.context }, { diff: change, stopped }));
          if (r.proof) {
            bypasses.push(r.proof);
            past = `In a browser, another attack gets past your change. Its steps: ${JSON.stringify(r.proof.exploit.steps)}`;
          } else suspected = r.suspected;
        } else {
          const r = await attackWithTests(f, { backend: attacker, ctx, stateRoot: env.stateRoot, diff: change });
          if (r.outcome === "bypassed") {
            bypassTests = r.tests;
            past = `Another attack gets past your change: ${r.how}\nThis test shows it:\n${sourceOf(r.tests, "attack")}`;
          } else if (r.outcome === "suspected") suspected = r.why;
        }
        if (past) {
          log.info(`  attack: got past the patch ${where}`);
          feedback = `${past}\nFix the cause, so that no input of this kind gets through, and not only this one.`;
          base.attack = `got past a patch ${where}`;
          tell("rejected", "attack");
          await discardChanges(cwd);
          continue;
        }
        base.attack = suspected ? `an agent suspects a way around this patch, and it could not be shown: ${suspected}` : `an agent looked for a way around the patch and could show none ${where}`;
        // A commit can become public, and the way in may be real: only that there is a question.
        attackLine = suspected
          ? "an agent suspects a way around this patch, and it could not be shown. Read the local report of levi before you merge."
          : `an agent looked for a way around this patch and could show none ${where}`;
      } catch (e) {
        base.attack = `not tried: ${(e as Error).message.slice(0, 300)}`;
      }
      log.info(`  attack: ${plain(base.attack, 200)}`);
    } else base.attack = undefined;

    // Gate 5: blind review by a second agent that never sees the finding text
    const diff = await workingDiff(cwd);
    if (cfg.fix.review) {
      let verdict = "";
      let reason = "";
      try {
        // An answer that breaks off is no verdict on the patch: ask once more, then reject.
        for (let ask = 0; ask < 2 && !verdict; ask++) {
          const rv = await reviewer.run({
            role: "review",
            system: reviewSystem(),
            prompt: reviewPrompt(f.file, f.line, f.category, diff),
            ctx,
            stateRoot: env.stateRoot,
            label: `blind review ${f.fingerprint.slice(0, 16)}`,
          });
          by = rv;
          verdict = (field(rv.text, "REVIEW") ?? "").toUpperCase();
          reason = field(rv.text, "REASON") ?? (verdict ? "" : "the reviewer gave no verdict");
        }
      } catch (e) {
        reason = `review failed: ${(e as Error).message}`;
      }
      if (!verdict.startsWith("ACCEPT")) {
        feedback = `A reviewer rejected the patch: ${reason || "no reason given"}`;
        tell("rejected", "review");
        await discardChanges(cwd);
        if (attempt === last()) return { ...base, outcome: "rejected", detail: feedback, rationale };
        continue;
      }
    }

    const testLine = !separateTests
      ? `Tests: ${testNote ?? "n/a"}`
      : regression?.status === "verified"
        ? `Regression test (fails without this patch, passes with it): ${regression.files.join(", ")}${regression.asserts ? `\n${regression.asserts}` : ""}${regression.command ? `\nRun it: ${regression.command}` : ""}`
        : `Regression test: none — ${regression?.detail ?? "not attempted"}`;
    const commit = await commitAll(
      cwd,
      `fix(security): ${shortTitle(f.title)}\n\n${f.ruleId} at ${f.file}:${f.line ?? "?"}\nlevi-finding: ${f.fingerprint}\n\n${[explained(tag(text, "explain")), rationale ? `Details: ${rationale}` : ""].filter(Boolean).join("\n\n")}\n\n${testLine}${proof ? `\nBrowser: ${base.browser}` : ""}${attackLine ? `\nAttack: ${attackLine}` : ""}`,
      cfg.output.commitDetails ? { agent: wrote, reviewer: by?.backend } : null,
    );
    tell("accepted");
    return {
      ...base,
      outcome: "committed",
      commit,
      detail: "ok",
      rationale,
      testNote,
      regressionTest: regression,
      reviewed: reviewedBy(cfg, wrote, by?.backend, { wrote: run.model, by: by?.model }),
    };
  }
  return { ...base, outcome: "rejected", detail: feedback ?? "gave up" };
}
