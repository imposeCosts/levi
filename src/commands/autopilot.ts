import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { readActionsLock } from "../detect/actions-lock.js";
import { addDefaultPermissions, ciFixFor, isWorkflowFix, disablePersistCredentials, gitHubResolver, pinActions, type Resolver } from "../ci/fixers.js";
import type { BackendName, LedgerEntry, Severity } from "../config/schema.js";
import { SEVERITY_ORDER } from "../config/schema.js";
import { ProjectState } from "../config/state.js";
import { writeContextPack } from "../context/pack.js";
import { prBody } from "../git/pr.js";
import { openDraftPr } from "../git/pull-request.js";
import { commitAll, commitCount, createWorktree, discardChanges, exportPatches, removeWorktree, runStamp, type Worktree } from "../git/worktree.js";
import type { Plan, PlanItem, RefTarget } from "../plan/plan.js";
import { scanRepo } from "../scanners/run.js";
import { hasNoRule } from "../triage/hunt.js";
import { mergeScan, openFindings } from "../triage/ledger.js";
import { runUsage } from "../util/events.js";
import { formatUsage } from "../util/event-print.js";
import { bold, dim, green, log, red, yellow } from "../util/log.js";
import { fixPackageSettings, isPackageSetting } from "../deps/package-settings.js";
import { agentFor, applyDecisions, type DepDecision } from "./deps.js";
import { countReviews, type ReviewCount, type Reviewed, reviewNote } from "../fix/reviewed.js";
import { type Attempt, fixableFindings, fixBackends, fixFindings, testsPass } from "./fix.js";
import { resolveTarget, upgradeIn } from "./upgrade.js";
import { canAsk } from "../util/ask.js";

/**
 * `levi secure --apply`: carry out the reviewed plan on ONE branch. Code fixes go through every
 * gate `levi fix` has, dependency updates through the supply-chain gate, CI findings through
 * deterministic fixers. Then the branch is rescanned and a before/after report is written.
 * A cost or time budget stops it cleanly; `--resume` continues where it stopped.
 */

export interface ApplyOptions {
  backend?: BackendName;
  /** Apply without asking. */
  yes?: boolean;
  /** Stop starting new work once reported agent cost reaches this many USD. */
  budget?: number;
  /** Stop starting new work after this many minutes. */
  maxMinutes?: number;
  pr?: boolean;
  /** Only items with these priorities (default: all). */
  priorities?: Array<PlanItem["priority"]>;
  /** For tests: resolve action tags without the network. */
  resolver?: Resolver;
  /** Rescan the branch at the end (default true). */
  rescan?: boolean;
  /** Refresh SECURITY_CONTEXT.md and the SBOM at the end (default true). */
  context?: boolean;
}

type Outcome = "done" | "partial" | "failed" | "by-hand" | "skipped";
export interface ItemResult {
  id: string;
  title: string;
  kind: PlanItem["kind"];
  outcome: Outcome;
  detail: string;
  commits: number;
  /** Who reviewed the code changes. Absent in runs of earlier versions. */
  reviews?: ReviewCount;
}

export interface RunFile {
  id: string;
  createdAt: string;
  planFile: string;
  worktree: Worktree;
  before: Record<Severity, number>;
  items: Record<string, ItemResult>;
  /** Set when the run stopped early (budget, time) and can be resumed. */
  stopped?: string;
  done: boolean;
}

const runsDir = (state: ProjectState) => path.join(state.workDir, "runs");

export const countBySeverity = (fs: Array<{ severity: Severity }>): Record<Severity, number> =>
  Object.fromEntries(SEVERITY_ORDER.map((s) => [s, fs.filter((f) => f.severity === s).length])) as Record<Severity, number>;

/** Why to stop before starting more work, or null. */
export function budgetStop(o: { budget?: number; maxMinutes?: number }, started: number, costUsd: number | undefined, now = Date.now()): string | null {
  if (o.budget !== undefined && (costUsd ?? 0) >= o.budget) return `cost budget reached ($${(costUsd ?? 0).toFixed(2)} of $${o.budget.toFixed(2)})`;
  if (o.maxMinutes !== undefined && now - started >= o.maxMinutes * 60_000) return `time budget reached (${o.maxMinutes} min)`;
  return null;
}

const PRIORITY_RANK = { now: 0, next: 1, later: 2 } as const;

/** Items worth running, in order: now, next, later; the plan's order within each. */
export function actionableItems(plan: Plan, priorities?: Array<PlanItem["priority"]>): PlanItem[] {
  return plan.items
    .filter((i) => !priorities || priorities.includes(i.priority))
    .map((item, idx) => ({ item, idx }))
    .sort((a, b) => PRIORITY_RANK[a.item.priority] - PRIORITY_RANK[b.item.priority] || a.idx - b.idx)
    .map((x) => x.item);
}

/** Split an item's references into the work each engine does. */
export function workFor(item: PlanItem, refs: RefTarget[]): { code: LedgerEntry[]; ci: LedgerEntry[]; settings: LedgerEntry[]; deps: DepDecision[]; upgrades: LedgerEntry[]; manual: string[] } {
  const targets = item.refs.map((r) => refs.find((x) => x.ref === r)).filter((x): x is RefTarget => !!x);
  const findings = targets.filter((t) => t.kind === "finding" && t.finding).map((t) => t.finding!);
  const ci = findings.filter((f) => isWorkflowFix(f));
  const settings = findings.filter(isPackageSetting);
  const code = fixableFindings(findings);
  const upgrades = findings.filter((f) => f.ruleId.startsWith("levi.eol."));
  const deps = targets.filter((t) => t.kind === "dependency" && t.dep?.final === "allow").map((t) => t.dep!);
  const handled = (f?: LedgerEntry) => !!f && (ci.includes(f) || settings.includes(f) || code.includes(f) || upgrades.includes(f));
  // A vulnerable package that this item updates is no extra work; whether the update worked is reported with it.
  const updated = new Set(deps.map((d) => d.candidate?.name));
  const manual = [...new Set(targets.filter((t) => !handled(t.finding) && !(t.finding?.packageName && updated.has(t.finding.packageName)) && !(t.dep && deps.includes(t.dep))).map((t) => t.label))];
  return { code, ci, settings, deps, upgrades, manual };
}

/** Apply the CI fixers to the workflow files these findings are in; one commit per file. */
export async function fixWorkflows(wt: Worktree, findings: LedgerEntry[], resolver: Resolver, commitDetails = true): Promise<{ commits: number; notes: string[] }> {
  const byFile = new Map<string, Set<string>>();
  for (const f of findings) {
    const fx = ciFixFor(f.ruleId);
    if (f.file && fx) byFile.set(f.file, (byFile.get(f.file) ?? new Set()).add(fx));
  }
  let commits = 0;
  const notes: string[] = [];
  for (const [file, fixes] of byFile) {
    const abs = path.join(wt.path, file);
    if (!existsSync(abs)) {
      notes.push(`${file}: not found`);
      continue;
    }
    let text = readFileSync(abs, "utf8");
    const did: string[] = [];
    if (fixes.has("pin-actions")) {
      const r = await pinActions(text, resolver, readActionsLock(wt.path).get(file));
      text = r.text;
      if (r.pinned.length) did.push(`pinned ${r.pinned.length} action(s) to commit SHAs`);
      if (r.unresolved.length) notes.push(`${file}: could not resolve ${r.unresolved.join(", ")}`);
    }
    if (fixes.has("default-permissions")) {
      const r = addDefaultPermissions(text);
      text = r.text;
      if (r.changed) did.push("added permissions: contents: read");
    }
    if (fixes.has("persist-credentials")) {
      const r = disablePersistCredentials(text);
      text = r.text;
      if (r.changed) did.push(`set persist-credentials: false on ${r.changed} checkout(s)`);
      if (r.skipped) notes.push(`${file}: persist-credentials left as is (${r.skipped})`);
    }
    if (!did.length) continue;
    writeFileSync(abs, text);
    await commitAll(wt.path, `ci: harden ${file}\n\n${did.map((d) => `- ${d}`).join("\n")}\n\nDeterministic fix by levi secure --apply.`, commitDetails ? {} : null);
    commits++;
    notes.push(`${file}: ${did.join("; ")}`);
  }
  return { commits, notes };
}

function saveRun(state: ProjectState, run: RunFile): void {
  mkdirSync(runsDir(state), { recursive: true });
  writeFileSync(path.join(runsDir(state), `${run.id}.json`), `${JSON.stringify(run, null, 2)}\n`);
}

/** The latest run that stopped before it finished. */
export function resumableRun(state: ProjectState): RunFile | null {
  if (!existsSync(runsDir(state))) return null;
  const runs = readdirSync(runsDir(state))
    .filter((f) => f.endsWith(".json"))
    .sort()
    .reverse();
  for (const f of runs) {
    try {
      const r = JSON.parse(readFileSync(path.join(runsDir(state), f), "utf8")) as RunFile;
      if (!r.done) return r;
    } catch {
      /* skip unreadable */
    }
  }
  return null;
}

/** A branch was removed on purpose: its stopped run cannot continue. */
export function forgetRuns(state: ProjectState, branch: string): void {
  for (let r = resumableRun(state); r?.worktree.branch === branch; r = resumableRun(state)) saveRun(state, { ...r, done: true });
}

/** The newest run, finished or not. */
export function latestRun(state: ProjectState): RunFile | null {
  if (!existsSync(runsDir(state))) return null;
  for (const f of readdirSync(runsDir(state))
    .filter((x) => x.endsWith(".json"))
    .sort()
    .reverse()) {
    try {
      return JSON.parse(readFileSync(path.join(runsDir(state), f), "utf8")) as RunFile;
    } catch {
      /* skip unreadable */
    }
  }
  return null;
}

/** Whether an earlier --apply run already worked on this plan. */
export function planWasRun(state: ProjectState, planFile: string): boolean {
  if (!existsSync(runsDir(state))) return false;
  return readdirSync(runsDir(state)).some((f) => {
    try {
      return path.basename((JSON.parse(readFileSync(path.join(runsDir(state), f), "utf8")) as RunFile).planFile) === path.basename(planFile);
    } catch {
      return false;
    }
  });
}

/** Whether levi can do any of this item itself. */
export function hasWork(item: PlanItem, plan: Plan): boolean {
  const w = workFor(item, plan.context.refs);
  return w.code.length + w.ci.length + w.settings.length + w.deps.length + w.upgrades.length > 0;
}

/** Ask before changing anything (or require --yes without a terminal). */
async function confirmApply(n: number, opts: ApplyOptions): Promise<boolean> {
  if (opts.yes) return true;
  if (!canAsk()) throw new Error("secure --apply cannot ask without a terminal. Coding agents: run `levi next`, show the plan to the user and use the command it gives. Scripts: --yes");
  const { confirm } = await import("@inquirer/prompts");
  return confirm({
    message: `Apply ${n} plan item${n === 1 ? "" : "s"} on a new branch? Your checkout is not touched and nothing is pushed${opts.pr ? " (a draft PR is opened at the end)" : ""}.`,
    default: true,
  });
}

export async function applyPlan(root: string, plan: Plan, planFile: string, opts: ApplyOptions, resume?: RunFile): Promise<number> {
  const state = new ProjectState(root);
  const cfg = state.config();
  const items = actionableItems(plan, opts.priorities);
  const todo = items.filter((i) => !resume?.items[i.id]);
  if (todo.length === 0) {
    log.ok("nothing to apply");
    return 0;
  }
  if (!resume && !(await confirmApply(todo.length, opts))) {
    log.info("nothing applied");
    return 0;
  }

  const started = Date.now();
  const stamp = runStamp();
  let run: RunFile;
  if (resume) {
    if (!existsSync(resume.worktree.path)) throw new Error(`the worktree of run ${resume.id} is gone (${resume.worktree.path}); start a new run with \`levi secure --apply\``);
    run = { ...resume, stopped: undefined };
    log.step(`resuming ${run.id} on branch ${run.worktree.branch}: ${todo.length} item(s) left`);
  } else {
    const wt = await createWorktree(root, state.workDir, `${cfg.output.branchPrefix}secure-${stamp}`, cfg.fix.worktreeDir);
    run = { id: `secure-${stamp}`, createdAt: new Date().toISOString(), planFile, worktree: wt, before: countBySeverity(openFindings(state.ledger())), items: {}, done: false };
    saveRun(state, run);
    log.step(`applying ${todo.length} plan item(s) on branch ${wt.branch}`);
  }
  const wt = run.worktree;
  let told = false;
  const stop = () => {
    const u = runUsage();
    if (opts.budget !== undefined && u.agents && u.cost_usd === undefined && !told) {
      told = true;
      log.warn(`this agent does not report what it costs, so the budget cannot stop it${opts.maxMinutes === undefined ? ": use --max-minutes" : "; the time limit still does"}`);
    }
    return budgetStop(opts, started, u.cost_usd);
  };

  let backends: Awaited<ReturnType<typeof fixBackends>> | null = null;
  let baselineTestsPass: boolean | null | undefined;
  const policy = state.depPolicy();
  let depAgent: Awaited<ReturnType<typeof agentFor>> | undefined;

  for (const item of todo) {
    const why = stop();
    if (why) {
      run.stopped = why;
      log.warn(`stopping: ${why}. Continue later with \`levi secure --apply --resume\`.`);
      break;
    }
    const work = workFor(item, plan.context.refs);
    log.info(`\n${bold(item.id)} ${item.title} ${dim(`[${item.kind} · ${item.priority}]`)}`);
    const before = await commitCount(wt.path, wt.base);
    const details: string[] = [];
    const reviewed: Array<Reviewed | undefined> = [];
    let failures = 0;
    let attempted = 0;
    try {
      if (work.ci.length) {
        attempted += work.ci.length;
        const r = await fixWorkflows(wt, work.ci, opts.resolver ?? gitHubResolver, cfg.output.commitDetails);
        details.push(...r.notes);
      }
      if (work.settings.length) {
        attempted += work.settings.length;
        const r = await fixPackageSettings(wt.path, work.settings, cfg.output.commitDetails);
        failures += r.failed;
        details.push(...r.notes);
      }
      if (work.code.length) {
        attempted += work.code.length;
        backends ??= await fixBackends(cfg, opts.backend);
        const r = await fixFindings(state, wt, work.code, backends, { baselineTestsPass, stop });
        baselineTestsPass = r.baselineTestsPass;
        const summary = summarizeFixes(r.results);
        reviewed.push(...r.results.map((x) => x.reviewed));
        failures += r.results.filter((x) => x.outcome !== "committed" && x.outcome !== "false_positive").length + (work.code.length - r.results.length);
        details.push(summary);
        // No agent could run (usage spent, login broken): pause the whole run, resumable.
        if (r.paused) run.stopped = r.paused;
      }
      for (const f of work.upgrades) {
        attempted++;
        const product = f.ruleId.slice("levi.eol.".length);
        const to = /Upgrade to .*? (\d[\w.]*)/.exec(f.message)?.[1];
        const target = await resolveTarget(wt.path, `${product}${to ? `@${to}` : ""}`, state.workDir);
        baselineTestsPass ??= await testsPass(wt.path, cfg);
        const r = await upgradeIn(state, wt, target, { backend: opts.backend, baselineTestsPass });
        if (r.outcome !== "committed") failures++;
        reviewed.push(r.reviewed);
        details.push(`${r.what}: ${r.outcome}${r.outcome === "committed" ? "" : ` (${r.detail.slice(0, 120)})`}${r.needs ? `; still needed: ${r.needs.slice(0, 100)}` : ""}`);
      }
      if (work.deps.length) {
        attempted += work.deps.length;
        depAgent ??= await agentFor(root, state, cfg, policy, opts.backend);
        await applyDecisions(wt, work.deps, policy, depAgent, cfg.output.commitDetails);
        const applied = work.deps.filter((d) => d.applied);
        failures += work.deps.length - applied.length;
        details.push(
          `${applied.length}/${work.deps.length} update(s) applied${work.deps
            .filter((d) => !d.applied)
            .map((d) => `; ${d.candidate.name} held: ${(d.note ?? "").slice(0, 100)}`)
            .join("")}`,
        );
      }
    } catch (e) {
      failures++;
      details.push(`error: ${(e as Error).message.split("\n")[0]}`);
      await discardChanges(wt.path).catch(() => {});
    }
    if (work.manual.length) details.push(`by hand: ${work.manual.slice(0, 5).join("; ")}${work.manual.length > 5 ? " …" : ""}`);
    const commits = (await commitCount(wt.path, wt.base)) - before;
    const outcome: Outcome = attempted === 0 ? "by-hand" : commits === 0 && failures > 0 ? "failed" : failures > 0 || work.manual.length ? "partial" : commits === 0 ? "skipped" : "done";
    run.items[item.id] = { id: item.id, title: item.title, kind: item.kind, outcome, detail: details.join(" · "), commits, reviews: countReviews(reviewed) };
    saveRun(state, run);
    const mark = outcome === "done" ? green("✓") : outcome === "partial" ? yellow("◐") : outcome === "by-hand" || outcome === "skipped" ? dim("·") : red("✗");
    log.info(`${mark} ${item.id} ${outcome}${commits ? ` · ${commits} commit${commits === 1 ? "" : "s"}` : ""}`);
    if (outcome !== "done") for (const d of details) log.info(dim(`    ${d.slice(0, 300)}`));
    if (run.stopped) {
      log.warn(`stopping: ${run.stopped}. Continue later with \`levi secure --apply --resume\`.`);
      break;
    }
  }

  // After: rescan the branch, write the report, patches and PR.
  const committed = await commitCount(wt.path, wt.base);
  let after: Record<Severity, number> | null = null;
  if (!run.stopped && opts.rescan !== false) {
    log.step("rescanning the branch");
    try {
      // Merge into a copy of the ledger so "after" is weighed and filtered exactly like "before".
      const outcome = await scanRepo(wt.path, cfg, state.workDir);
      const copy = structuredClone(state.ledger());
      await mergeScan(copy, outcome.findings, {
        cfg,
        project: state.project(),
        suppressions: state.suppressions(),
        root: wt.path,
        completeTools: outcome.completeTools,
        threatModel: state.threatModel(),
        missingPacks: outcome.missingPacks,
      });
      // A scanner cannot say that what an agent or a report found is gone; the fix was checked before it was committed.
      after = countBySeverity(openFindings(copy).filter((f) => !(hasNoRule(f) && f.fix?.commit && f.fix.branch === wt.branch)));
    } catch (e) {
      log.warn(`rescan failed: ${(e as Error).message}`);
    }
  }
  const extra: string[] = [];
  if (committed > 0 && cfg.output.patches) {
    const files = await exportPatches(wt.path, wt.base, path.join(state.reportsDir, `patches-${run.id}`));
    extra.push(`Patches: ${files.map((f) => `\`${path.relative(root, f)}\``).join(", ")}`);
  }
  const reviews = reviewSummary(run);
  if (totalReviews(run).same) log.warn(reviews.replaceAll("**", ""));
  const report = renderApplyReport(run, plan, after, committed, extra);
  if (!run.stopped && committed > 0 && (opts.pr ?? cfg.output.draftPr)) {
    try {
      const total = (n: Record<Severity, number>) => SEVERITY_ORDER.reduce((sum, s) => sum + n[s], 0);
      const undone = Object.values(run.items).filter((i) => i.outcome !== "done").length;
      const body = await prBody(
        wt.path,
        wt.base,
        wt.branch,
        [
          `Open findings: ${total(run.before)} before, ${after ? `${total(after)} after` : "**not rescanned after**"}.${undone ? ` ${undone} plan item(s) not fully done.` : ""}`,
          ...(reviews ? [reviews] : []),
          "CI changes: check that jobs needing more than `contents: read` declare their own `permissions:`.",
        ],
        state.ledger().findings,
      );
      const url = await openDraftPr(wt.path, { branch: wt.branch, title: `levi: security fixes and updates (${committed})`, body, since: wt.base, findings: state.ledger().findings });
      log.ok(`draft PR: ${url}`);
    } catch (e) {
      log.warn(`draft PR not opened: ${(e as Error).message}`);
    }
  }
  const reportPath = state.writeReport(`${run.id}.md`, report);
  run.done = !run.stopped;
  saveRun(state, run);
  if (run.done) {
    await removeWorktree(root, wt, committed === 0);
    if (opts.context !== false) {
      try {
        const files = await writeContextPack(root, { sbom: true });
        log.ok(`security context refreshed: ${files.map((f) => path.relative(root, f)).join(", ")}`);
      } catch (e) {
        log.warn(`security context not refreshed: ${(e as Error).message}`);
      }
    }
  }

  log.info("");
  log.ok(`report: ${path.relative(process.cwd(), reportPath) || reportPath}`);
  if (committed > 0) log.ok(`${committed} commit(s) on branch ${wt.branch}. Review with: git log -p ${wt.base.slice(0, 10)}..${wt.branch}`);
  else log.warn("nothing was committed");
  return committed > 0 ? 0 : 1;
}

function summarizeFixes(results: Attempt[]): string {
  const by = (o: Attempt["outcome"]) => results.filter((r) => r.outcome === o).length;
  return [
    `${by("committed")} fixed`,
    by("false_positive") ? `${by("false_positive")} false positive` : "",
    by("rejected") + by("not_fixable") + by("error") ? `${by("rejected") + by("not_fixable") + by("error")} not fixed` : "",
  ]
    .filter(Boolean)
    .join(", ");
}

function totalReviews(run: RunFile): ReviewCount {
  const n: ReviewCount = { other: 0, same: 0, none: 0 };
  for (const i of Object.values(run.items)) for (const k of ["other", "same", "none"] as const) n[k] += i.reviews?.[k] ?? 0;
  return n;
}
const reviewSummary = (run: RunFile) => reviewNote(totalReviews(run));

export function renderApplyReport(run: RunFile, plan: Plan, after: Record<Severity, number> | null, committed: number, extra: string[] = []): string {
  const esc = (s: string) => s.replace(/\|/g, "\\|").replace(/\n/g, " ");
  const out = [
    `# levi secure --apply: ${plan.project}`,
    "",
    `_Run ${run.id}, started ${run.createdAt.slice(0, 16).replace("T", " ")} UTC. Plan: \`${path.basename(run.planFile)}\`._`,
    "",
    `- Branch: \`${run.worktree.branch}\` (${committed} commit${committed === 1 ? "" : "s"} on ${run.worktree.base.slice(0, 10)}). Nothing was merged.`,
    `- Agent usage: ${formatUsage(runUsage())}${runUsage().reported ? "" : ""}`,
    ...(run.stopped ? [`- **Stopped early: ${run.stopped}.** Continue with \`levi secure --apply --resume\`.`] : []),
    "",
    "## Open findings, before and after",
    "",
    `| severity | before | after (branch rescan) |`,
    "|---|---|---|",
    ...SEVERITY_ORDER.map((s) => `| ${s} | ${run.before[s]} | ${after ? after[s] : "—"} |`),
    "",
    "## Plan items",
    "",
    "| item | outcome | commits | details |",
    "|---|---|---|---|",
    ...Object.values(run.items).map((r) => `| ${r.id} ${esc(r.title).slice(0, 70)} | ${r.outcome} | ${r.commits} | ${esc(r.detail).slice(0, 300)} |`),
    "",
    ...(reviewSummary(run) ? [`Review: ${reviewSummary(run)}`, ""] : []),
    "Every code fix was rescanned, and tested where the suite passes on HEAD, before it was committed; every dependency update passed the supply-chain gate, including the transitive packages it pulls in. CI changes are deterministic edits: check that jobs needing more than `contents: read` declare their own `permissions:`.",
    "",
    ...extra,
  ];
  return `${out.join("\n")}\n`;
}
